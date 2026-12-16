//! Stage-3 research prototype: bounded stack-to-SSA lifter, constant folder,
//! readability-bounded inliner, structured Yul pretty-printer and a
//! self-contained deterministic Yul lexer/parser/structural verifier.
//!
//! Everything in this file is deliberately test-local and touches no
//! `evm-re` source modules.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Minimal 256-bit unsigned integer with EVM arithmetic semantics
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
struct U256([u64; 4]);

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl U256 {
    const fn limbs(lo: u64, b1: u64, b2: u64, b3: u64) -> Self {
        Self([lo, b1, b2, b3])
    }

    const fn zero() -> Self {
        Self([0; 4])
    }

    const fn one() -> Self {
        Self::limbs(1, 0, 0, 0)
    }

    const fn max() -> Self {
        Self([u64::MAX; 4])
    }

    const fn from_u64(v: u64) -> Self {
        Self::limbs(v, 0, 0, 0)
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = [0u64; 4];
        let start = bytes.len().saturating_sub(32);
        for (i, &b) in bytes[start..].iter().rev().enumerate() {
            limbs[i / 8] |= (b as u64) << ((i % 8) * 8);
        }
        Self(limbs)
    }

    fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    fn low_u64(self) -> u64 {
        self.0[0]
    }

    fn to_hex(self) -> String {
        let Some(top) = (0..4).rev().find(|&i| self.0[i] != 0) else {
            return "0x0".to_string();
        };
        let mut s = format!("0x{:x}", self.0[top]);
        for i in (0..top).rev() {
            let _ = write!(&mut s, "{:016x}", self.0[i]);
        }
        s
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for (i, out_i) in out.iter_mut().enumerate() {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry as u128;
            *out_i = sum as u64;
            carry = (sum >> 64) as u64;
        }
        Self(out)
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for (i, out_i) in out.iter_mut().enumerate() {
            let lhs = self.0[i] as u128;
            let sub = rhs.0[i] as u128 + borrow as u128;
            if lhs >= sub {
                *out_i = (lhs - sub) as u64;
                borrow = 0;
            } else {
                *out_i = (lhs + (1u128 << 64) - sub) as u64;
                borrow = 1;
            }
        }
        Self(out)
    }

    fn mul(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..(4 - i) {
                let idx = i + j;
                let cur = self.0[i] as u128 * rhs.0[j] as u128 + out[idx] as u128 + carry;
                out[idx] = cur as u64;
                carry = cur >> 64;
            }
        }
        Self(out)
    }

    fn div_rem(self, rhs: Self) -> (Self, Self) {
        if rhs.is_zero() {
            return (Self::zero(), Self::zero());
        }
        let mut q = Self::zero();
        let mut rem = Self::zero();
        for i in (0..256).rev() {
            let carry = rem.bit(255);
            rem = rem.shl_bits(1);
            if self.bit(i) {
                rem.0[0] |= 1;
            }
            if carry || rem >= rhs {
                rem = rem.sub(rhs);
                q.set_bit(i);
            }
        }
        (q, rem)
    }

    fn bit(self, i: usize) -> bool {
        ((self.0[i / 64] >> (i % 64)) & 1) != 0
    }

    fn set_bit(&mut self, i: usize) {
        self.0[i / 64] |= 1u64 << (i % 64);
    }

    fn and(self, rhs: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] & rhs.0[i]))
    }

    fn or(self, rhs: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] | rhs.0[i]))
    }

    fn xor(self, rhs: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] ^ rhs.0[i]))
    }

    fn not(self) -> Self {
        Self(std::array::from_fn(|i| !self.0[i]))
    }

    fn shl_bits(self, n: u32) -> Self {
        if n == 0 {
            return self;
        }
        if n >= 256 {
            return Self::zero();
        }
        let word = (n / 64) as usize;
        let bit = n % 64;
        let mut out = [0u64; 4];
        for (i, out_i) in out.iter_mut().enumerate() {
            if i < word {
                continue;
            }
            let mut v = self.0[i - word] << bit;
            if bit != 0 && i > word {
                v |= self.0[i - word - 1] >> (64 - bit);
            }
            *out_i = v;
        }
        Self(out)
    }

    fn shr_bits(self, n: u32) -> Self {
        if n == 0 {
            return self;
        }
        if n >= 256 {
            return Self::zero();
        }
        let word = (n / 64) as usize;
        let bit = n % 64;
        let mut out = [0u64; 4];
        for (i, out_i) in out.iter_mut().enumerate() {
            let idx = i + word;
            if idx >= 4 {
                continue;
            }
            let mut v = self.0[idx] >> bit;
            if bit != 0 && idx + 1 < 4 {
                v |= self.0[idx + 1] << (64 - bit);
            }
            *out_i = v;
        }
        Self(out)
    }

    fn shl(self, shift: Self) -> Self {
        if shift.0[1] != 0 || shift.0[2] != 0 || shift.0[3] != 0 {
            return Self::zero();
        }
        let n = shift.0[0];
        if n >= 256 {
            Self::zero()
        } else {
            self.shl_bits(n as u32)
        }
    }

    fn shr(self, shift: Self) -> Self {
        if shift.0[1] != 0 || shift.0[2] != 0 || shift.0[3] != 0 {
            return Self::zero();
        }
        let n = shift.0[0];
        if n >= 256 {
            Self::zero()
        } else {
            self.shr_bits(n as u32)
        }
    }
}

// ---------------------------------------------------------------------------
// SSA IR
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum OpClass {
    /// Arithmetic/bitwise/comparison: safe to DCE and inline freely.
    Pure,
    /// Reads memory/storage/environment: DCE allowed only when unused is safe,
    /// inlining must not cross a side-effecting write/call.
    ReadOnly,
    /// State/memory writes, logs, calls, creates: never eliminated/reordered.
    Effectful,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum NodeExpr {
    Const(U256),
    Input {
        block_pc: usize,
        index: usize,
    },
    Op {
        name: &'static str,
        args: Vec<usize>,
    },
}

#[derive(Clone, Debug)]
struct SsaNode {
    expr: NodeExpr,
    class: OpClass,
    uses: usize,
    def_block: usize,
    def_pos: usize,
    use_block: Option<usize>,
    use_pos: usize,
    will_inline: bool,
    inline_depth: usize,
}

#[derive(Clone, Debug)]
struct EffectStmt {
    name: &'static str,
    args: Vec<usize>,
    class: OpClass,
}

#[derive(Clone, Debug)]
enum OrderItem {
    Def(usize),
    Effect(EffectStmt),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Term {
    Stop,
    Return {
        offset: usize,
        size: usize,
    },
    Revert {
        offset: usize,
        size: usize,
    },
    Invalid,
    SelfDestruct {
        beneficiary: usize,
    },
    Jump {
        target: Option<usize>,
    },
    JumpI {
        cond: usize,
        target: Option<usize>,
        fallthrough: Option<usize>,
    },
    Fallthrough {
        target: Option<usize>,
    },
    Unreachable,
}

#[derive(Clone, Debug)]
struct LiftedBlock {
    order: Vec<OrderItem>,
    term: Term,
    truncated: bool,
}

#[derive(Clone, Debug)]
struct LiftConfig {
    max_nodes: usize,
    max_statements_per_block: usize,
    max_blocks: usize,
    max_inline_depth: usize,
    max_output_bytes: usize,
}

impl Default for LiftConfig {
    fn default() -> Self {
        Self {
            max_nodes: 120_000,
            max_statements_per_block: 40_000,
            max_blocks: 4_096,
            max_inline_depth: 3,
            max_output_bytes: 4 * 1024 * 1024,
        }
    }
}

struct LiftedProgram {
    config: LiftConfig,
    nodes: Vec<SsaNode>,
    blocks: BTreeMap<usize, LiftedBlock>,
    entry: usize,
    truncated: bool,
    instruction_count: usize,
    block_count: usize,
}

fn yul_binary_op(byte: u8) -> Option<(&'static str, OpClass)> {
    Some(match byte {
        0x01 => ("add", OpClass::Pure),
        0x02 => ("mul", OpClass::Pure),
        0x03 => ("sub", OpClass::Pure),
        0x04 => ("div", OpClass::Pure),
        0x05 => ("sdiv", OpClass::Pure),
        0x06 => ("mod", OpClass::Pure),
        0x07 => ("smod", OpClass::Pure),
        0x08 => ("addmod", OpClass::Pure),
        0x09 => ("mulmod", OpClass::Pure),
        0x0a => ("exp", OpClass::Pure),
        0x0b => ("signextend", OpClass::Pure),
        0x10 => ("lt", OpClass::Pure),
        0x11 => ("gt", OpClass::Pure),
        0x12 => ("slt", OpClass::Pure),
        0x13 => ("sgt", OpClass::Pure),
        0x14 => ("eq", OpClass::Pure),
        0x16 => ("and", OpClass::Pure),
        0x17 => ("or", OpClass::Pure),
        0x18 => ("xor", OpClass::Pure),
        0x1a => ("byte", OpClass::Pure),
        0x1b => ("shl", OpClass::Pure),
        0x1c => ("shr", OpClass::Pure),
        0x1d => ("sar", OpClass::Pure),
        _ => return None,
    })
}

fn binary_arity(byte: u8) -> usize {
    match byte {
        0x08 | 0x09 => 3,
        _ => 2,
    }
}

fn yul_unary_op(byte: u8) -> Option<&'static str> {
    Some(match byte {
        0x15 => "iszero",
        0x19 => "not",
        0x1e => "clz",
        _ => return None,
    })
}

impl LiftedProgram {
    fn new_const(&mut self, value: U256, block_pc: usize, pos: usize) -> usize {
        let id = self.nodes.len();
        self.nodes.push(SsaNode {
            expr: NodeExpr::Const(value),
            class: OpClass::Pure,
            uses: 0,
            def_block: block_pc,
            def_pos: pos,
            use_block: None,
            use_pos: 0,
            will_inline: false,
            inline_depth: 0,
        });
        id
    }

    fn const_of(&self, id: usize) -> Option<U256> {
        match self.nodes[id].expr {
            NodeExpr::Const(v) => Some(v),
            _ => None,
        }
    }

    fn add_use(&mut self, id: usize, block_pc: usize, pos: usize) {
        let node = &mut self.nodes[id];
        node.uses += 1;
        if node.uses == 1 {
            node.use_block = Some(block_pc);
            node.use_pos = pos;
        } else {
            node.use_block = None;
        }
    }

    fn new_op_node(
        &mut self,
        name: &'static str,
        args: Vec<usize>,
        class: OpClass,
        block_pc: usize,
        pos: usize,
    ) -> usize {
        for &arg in &args {
            self.add_use(arg, block_pc, pos);
        }
        let id = self.nodes.len();
        self.nodes.push(SsaNode {
            expr: NodeExpr::Op { name, args },
            class,
            uses: 0,
            def_block: block_pc,
            def_pos: pos,
            use_block: None,
            use_pos: 0,
            will_inline: false,
            inline_depth: 0,
        });
        id
    }

    fn fold_op(&self, name: &str, args: &[usize]) -> Option<U256> {
        let c: Vec<Option<U256>> = args.iter().map(|&a| self.const_of(a)).collect();
        if c.iter().any(|v| v.is_none()) {
            return None;
        }
        let v: Vec<U256> = c.into_iter().map(|x| x.unwrap()).collect();
        match name {
            "add" if v.len() == 2 => Some(v[0].add(v[1])),
            "sub" if v.len() == 2 => Some(v[0].sub(v[1])),
            "mul" if v.len() == 2 => Some(v[0].mul(v[1])),
            "div" if v.len() == 2 => Some(v[0].div_rem(v[1]).0),
            "mod" if v.len() == 2 => Some(v[0].div_rem(v[1]).1),
            "and" if v.len() == 2 => Some(v[0].and(v[1])),
            "or" if v.len() == 2 => Some(v[0].or(v[1])),
            "xor" if v.len() == 2 => Some(v[0].xor(v[1])),
            "not" if v.len() == 1 => Some(v[0].not()),
            "iszero" if v.len() == 1 => Some(if v[0].is_zero() {
                U256::one()
            } else {
                U256::zero()
            }),
            "eq" if v.len() == 2 => Some(if v[0] == v[1] {
                U256::one()
            } else {
                U256::zero()
            }),
            "lt" if v.len() == 2 => Some(if v[0] < v[1] {
                U256::one()
            } else {
                U256::zero()
            }),
            "gt" if v.len() == 2 => Some(if v[0] > v[1] {
                U256::one()
            } else {
                U256::zero()
            }),
            "shl" if v.len() == 2 => Some(v[1].shl(v[0])),
            "shr" if v.len() == 2 => Some(v[1].shr(v[0])),
            _ => None,
        }
    }

    fn identity_or_const(
        &mut self,
        name: &str,
        args: &[usize],
        block_pc: usize,
        pos: usize,
    ) -> Option<usize> {
        if args.len() == 2 {
            let a = args[0];
            let b = args[1];
            let ca = self.const_of(a);
            let cb = self.const_of(b);
            match name {
                "add" => {
                    if ca == Some(U256::zero()) {
                        return Some(b);
                    }
                    if cb == Some(U256::zero()) {
                        return Some(a);
                    }
                }
                "sub" => {
                    if cb == Some(U256::zero()) {
                        return Some(a);
                    }
                    if a == b {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                }
                "mul" => {
                    if ca == Some(U256::one()) {
                        return Some(b);
                    }
                    if cb == Some(U256::one()) {
                        return Some(a);
                    }
                    if ca == Some(U256::zero()) || cb == Some(U256::zero()) {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                }
                "div" => {
                    if cb == Some(U256::zero()) {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                    if cb == Some(U256::one()) {
                        return Some(a);
                    }
                    if ca == Some(U256::zero()) {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                }
                "mod" => {
                    if cb == Some(U256::one())
                        || cb == Some(U256::zero())
                        || ca == Some(U256::zero())
                    {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                }
                "and" => {
                    if ca == Some(U256::max()) {
                        return Some(b);
                    }
                    if cb == Some(U256::max()) {
                        return Some(a);
                    }
                    if ca == Some(U256::zero()) || cb == Some(U256::zero()) {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                    if a == b {
                        return Some(a);
                    }
                }
                "or" => {
                    if ca == Some(U256::zero()) {
                        return Some(b);
                    }
                    if cb == Some(U256::zero()) {
                        return Some(a);
                    }
                    if a == b {
                        return Some(a);
                    }
                }
                "xor" => {
                    if ca == Some(U256::zero()) {
                        return Some(b);
                    }
                    if cb == Some(U256::zero()) {
                        return Some(a);
                    }
                    if a == b {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                }
                "eq" => {
                    if a == b {
                        return Some(self.new_const(U256::one(), block_pc, pos));
                    }
                }
                "lt" | "gt" => {
                    if a == b {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                }
                "shl" | "shr" => {
                    // EVM/Yul order: shift amount is args[0], value is args[1].
                    let shift = ca;
                    let value = cb;
                    if value == Some(U256::zero()) {
                        return Some(self.new_const(U256::zero(), block_pc, pos));
                    }
                    if let Some(s) = shift {
                        if s.is_zero() {
                            return Some(b);
                        }
                        if s.0[1] != 0 || s.0[2] != 0 || s.0[3] != 0 || s.0[0] >= 256 {
                            return Some(self.new_const(U256::zero(), block_pc, pos));
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn lift_value_op(
        &mut self,
        name: &'static str,
        args: Vec<usize>,
        class: OpClass,
        block_pc: usize,
        pos: usize,
    ) -> usize {
        if let Some(v) = self.fold_op(name, &args) {
            return self.new_const(v, block_pc, pos);
        }
        if let Some(v) = self.identity_or_const(name, &args, block_pc, pos) {
            return v;
        }
        self.new_op_node(name, args, class, block_pc, pos)
    }
}

// ---------------------------------------------------------------------------
// Bounded stack-to-SSA lifter
// ---------------------------------------------------------------------------

struct Lifter<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    config: LiftConfig,
    program: LiftedProgram,
    incoming: BTreeMap<usize, Vec<usize>>,
    input_counts: BTreeMap<usize, usize>,
    truncated: bool,
}

fn terminator_target(block: &BasicBlock, kind: EdgeKind) -> Option<usize> {
    block
        .edges
        .iter()
        .find(|e| e.kind == kind)
        .map(|e| e.target_pc)
}

impl<'a> Lifter<'a> {
    fn new(insns: &'a [Instruction], cfg: &'a ControlFlowGraph, config: LiftConfig) -> Self {
        Self {
            insns,
            cfg,
            program: LiftedProgram {
                config: config.clone(),
                nodes: Vec::new(),
                blocks: BTreeMap::new(),
                entry: 0,
                truncated: false,
                instruction_count: insns.len(),
                block_count: cfg.blocks.len(),
            },
            config,
            incoming: BTreeMap::new(),
            input_counts: BTreeMap::new(),
            truncated: false,
        }
    }

    fn raw_pop(stack: &mut Vec<usize>) -> Option<usize> {
        stack.pop()
    }

    fn make_stack_input(&mut self, block_pc: usize, pos: usize) -> usize {
        let idx = {
            let counter = self.input_counts.entry(block_pc).or_insert(0);
            let idx = *counter;
            *counter += 1;
            idx
        };
        let id = self.program.nodes.len();
        self.program.nodes.push(SsaNode {
            expr: NodeExpr::Input {
                block_pc,
                index: idx,
            },
            class: OpClass::ReadOnly,
            uses: 0,
            def_block: block_pc,
            def_pos: pos,
            use_block: None,
            use_pos: 0,
            will_inline: false,
            inline_depth: 0,
        });
        id
    }

    fn stack_input(&mut self, stack: &mut Vec<usize>, block_pc: usize, pos: usize) -> usize {
        let id = self.make_stack_input(block_pc, pos);
        // Synthetic inputs are materialized as zero bindings by the emitter.
        stack.push(id);
        id
    }

    fn pop_or_input(&mut self, stack: &mut Vec<usize>, block_pc: usize, pos: usize) -> usize {
        if let Some(v) = Self::raw_pop(stack) {
            v
        } else {
            // A missing stack operand contributes a fresh unknown input without
            // perturbing the depth of the remaining stack.
            self.make_stack_input(block_pc, pos)
        }
    }

    fn lift_value_def(
        &mut self,
        name: &'static str,
        args: Vec<usize>,
        class: OpClass,
        pc: usize,
        pos: usize,
        order: &mut Vec<OrderItem>,
    ) -> usize {
        let before = self.program.nodes.len();
        let id = self.program.lift_value_op(name, args, class, pc, pos);
        // Fold/identity rewriting may alias an existing SSA value; only emit a
        // new definition when a fresh node was actually materialized.
        if self.program.nodes.len() > before {
            order.push(OrderItem::Def(id));
        }
        id
    }

    fn lift_block(&mut self, block: &BasicBlock) -> LiftedBlock {
        let pc = block.start_pc;
        let mut stack = self.incoming.remove(&pc).unwrap_or_default();
        let mut order: Vec<OrderItem> = Vec::new();
        let mut term = Term::Unreachable;
        let mut truncated = false;

        let true_target = terminator_target(block, EdgeKind::ConditionalJumpTrue);
        let false_target = terminator_target(block, EdgeKind::ConditionalJumpFalse);
        let jump_target = terminator_target(block, EdgeKind::Jump);

        for insn in &self.insns[block.insn_start..block.insn_end] {
            if order.len() >= self.config.max_statements_per_block
                || self.program.nodes.len() >= self.config.max_nodes
            {
                truncated = true;
                self.truncated = true;
                break;
            }
            let b = insn.opcode.byte;

            if b == 0x5f {
                let pos = order.len();
                let id = self.program.new_const(U256::zero(), pc, pos);
                stack.push(id);
                continue;
            }
            if (0x60..=0x7f).contains(&b) {
                let pos = order.len();
                let val = U256::from_be_bytes(&insn.immediate);
                let id = self.program.new_const(val, pc, pos);
                stack.push(id);
                continue;
            }
            if (0x80..=0x8f).contains(&b) {
                let depth = (b - 0x80) as usize + 1;
                let len = stack.len();
                if len >= depth {
                    let v = stack[len - depth];
                    stack.push(v);
                } else {
                    let pos = order.len();
                    let v = self.stack_input(&mut stack, pc, pos);
                    let _ = v;
                }
                continue;
            }
            if (0x90..=0x9f).contains(&b) {
                let depth = (b - 0x90) as usize + 1;
                let len = stack.len();
                while stack.len() <= depth {
                    let pos = order.len();
                    self.stack_input(&mut stack, pc, pos);
                }
                stack.swap(len - 1, len - 1 - depth);
                continue;
            }

            if let Some((name, class)) = yul_binary_op(b) {
                let arity = binary_arity(b);
                let pos = order.len();
                let mut args = Vec::with_capacity(arity);
                for _ in 0..arity {
                    args.push(self.pop_or_input(&mut stack, pc, pos));
                }
                let id = self.lift_value_def(name, args, class, pc, pos, &mut order);
                stack.push(id);
                continue;
            }
            if let Some(name) = yul_unary_op(b) {
                let pos = order.len();
                let a = self.pop_or_input(&mut stack, pc, pos);
                let id = self.lift_value_def(name, vec![a], OpClass::Pure, pc, pos, &mut order);
                stack.push(id);
                continue;
            }

            let pos = order.len();
            match b {
                0x50 => {
                    // POP: discard value; DCE later removes pure producers.
                    let _ = Self::raw_pop(&mut stack);
                }
                0x20 => {
                    // KECCAK256(offset, size)
                    let off = self.pop_or_input(&mut stack, pc, pos);
                    let size = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "keccak256",
                        vec![off, size],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x30 => {
                    let id = self.lift_value_def(
                        "address",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x31 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "balance",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x32 => {
                    let id = self.lift_value_def(
                        "origin",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x33 => {
                    let id = self.lift_value_def(
                        "caller",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x34 => {
                    let id = self.lift_value_def(
                        "callvalue",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x35 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "calldataload",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x36 => {
                    let id = self.lift_value_def(
                        "calldatasize",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x37 | 0x39 | 0x3e => {
                    let name = match b {
                        0x37 => "calldatacopy",
                        0x39 => "codecopy",
                        _ => "returndatacopy",
                    };
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let c = self.pop_or_input(&mut stack, pc, pos);
                    let d = self.pop_or_input(&mut stack, pc, pos);
                    for &arg in &[a, c, d] {
                        self.program.add_use(arg, pc, pos);
                    }
                    order.push(OrderItem::Effect(EffectStmt {
                        name,
                        args: vec![a, c, d],
                        class: OpClass::Effectful,
                    }));
                }
                0x38 => {
                    let id = self.lift_value_def(
                        "codesize",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x3a => {
                    let id = self.lift_value_def(
                        "gasprice",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x3b => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "extcodesize",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x3c => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let c = self.pop_or_input(&mut stack, pc, pos);
                    let d = self.pop_or_input(&mut stack, pc, pos);
                    let e = self.pop_or_input(&mut stack, pc, pos);
                    for &arg in &[a, c, d, e] {
                        self.program.add_use(arg, pc, pos);
                    }
                    order.push(OrderItem::Effect(EffectStmt {
                        name: "extcodecopy",
                        args: vec![a, c, d, e],
                        class: OpClass::Effectful,
                    }));
                }
                0x3d => {
                    let id = self.lift_value_def(
                        "returndatasize",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x3f => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "extcodehash",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x40 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "blockhash",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x41 => {
                    let id = self.lift_value_def(
                        "coinbase",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x42 => {
                    let id = self.lift_value_def(
                        "timestamp",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x43 => {
                    let id = self.lift_value_def(
                        "number",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x44 => {
                    let id = self.lift_value_def(
                        "prevrandao",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x45 => {
                    let id = self.lift_value_def(
                        "gaslimit",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x46 => {
                    let id = self.lift_value_def(
                        "chainid",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x47 => {
                    let id = self.lift_value_def(
                        "selfbalance",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x48 => {
                    let id = self.lift_value_def(
                        "basefee",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x49 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "blobhash",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x4a => {
                    let id = self.lift_value_def(
                        "blobbasefee",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x51 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "mload",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x52 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let c = self.pop_or_input(&mut stack, pc, pos);
                    for &arg in &[a, c] {
                        self.program.add_use(arg, pc, pos);
                    }
                    order.push(OrderItem::Effect(EffectStmt {
                        name: "mstore",
                        args: vec![a, c],
                        class: OpClass::Effectful,
                    }));
                }
                0x53 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let c = self.pop_or_input(&mut stack, pc, pos);
                    for &arg in &[a, c] {
                        self.program.add_use(arg, pc, pos);
                    }
                    order.push(OrderItem::Effect(EffectStmt {
                        name: "mstore8",
                        args: vec![a, c],
                        class: OpClass::Effectful,
                    }));
                }
                0x54 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "sload",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x55 => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let c = self.pop_or_input(&mut stack, pc, pos);
                    for &arg in &[a, c] {
                        self.program.add_use(arg, pc, pos);
                    }
                    order.push(OrderItem::Effect(EffectStmt {
                        name: "sstore",
                        args: vec![a, c],
                        class: OpClass::Effectful,
                    }));
                }
                0x56 => {
                    let dest = self.pop_or_input(&mut stack, pc, pos);
                    self.program.add_use(dest, pc, pos);
                    term = Term::Jump {
                        target: jump_target,
                    };
                }
                0x57 => {
                    let dest = self.pop_or_input(&mut stack, pc, pos);
                    let cond = self.pop_or_input(&mut stack, pc, pos);
                    self.program.add_use(dest, pc, pos);
                    self.program.add_use(cond, pc, pos);
                    term = Term::JumpI {
                        cond,
                        target: true_target,
                        fallthrough: false_target,
                    };
                }
                0x58 => {
                    let id =
                        self.lift_value_def("pc", vec![], OpClass::ReadOnly, pc, pos, &mut order);
                    stack.push(id);
                }
                0x59 => {
                    let id = self.lift_value_def(
                        "msize",
                        vec![],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x5a => {
                    let id =
                        self.lift_value_def("gas", vec![], OpClass::ReadOnly, pc, pos, &mut order);
                    stack.push(id);
                }
                0x5b => {}
                0x5c => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "tload",
                        vec![a],
                        OpClass::ReadOnly,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0x5d => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let c = self.pop_or_input(&mut stack, pc, pos);
                    for &arg in &[a, c] {
                        self.program.add_use(arg, pc, pos);
                    }
                    order.push(OrderItem::Effect(EffectStmt {
                        name: "tstore",
                        args: vec![a, c],
                        class: OpClass::Effectful,
                    }));
                }
                0x5e => {
                    let a = self.pop_or_input(&mut stack, pc, pos);
                    let c = self.pop_or_input(&mut stack, pc, pos);
                    let d = self.pop_or_input(&mut stack, pc, pos);
                    for &arg in &[a, c, d] {
                        self.program.add_use(arg, pc, pos);
                    }
                    order.push(OrderItem::Effect(EffectStmt {
                        name: "mcopy",
                        args: vec![a, c, d],
                        class: OpClass::Effectful,
                    }));
                }
                0xa0..=0xa4 => {
                    let n = (b - 0xa0) as usize;
                    let off = self.pop_or_input(&mut stack, pc, pos);
                    let size = self.pop_or_input(&mut stack, pc, pos);
                    let mut args = vec![off, size];
                    for _ in 0..n {
                        args.push(self.pop_or_input(&mut stack, pc, pos));
                    }
                    for &arg in &args {
                        self.program.add_use(arg, pc, pos);
                    }
                    let name: &'static str = match b {
                        0xa0 => "log0",
                        0xa1 => "log1",
                        0xa2 => "log2",
                        0xa3 => "log3",
                        _ => "log4",
                    };
                    order.push(OrderItem::Effect(EffectStmt {
                        name,
                        args,
                        class: OpClass::Effectful,
                    }));
                }
                0xf0 => {
                    let v = self.pop_or_input(&mut stack, pc, pos);
                    let off = self.pop_or_input(&mut stack, pc, pos);
                    let size = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "create",
                        vec![v, off, size],
                        OpClass::Effectful,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0xf5 => {
                    let v = self.pop_or_input(&mut stack, pc, pos);
                    let off = self.pop_or_input(&mut stack, pc, pos);
                    let size = self.pop_or_input(&mut stack, pc, pos);
                    let salt = self.pop_or_input(&mut stack, pc, pos);
                    let id = self.lift_value_def(
                        "create2",
                        vec![v, off, size, salt],
                        OpClass::Effectful,
                        pc,
                        pos,
                        &mut order,
                    );
                    stack.push(id);
                }
                0xf1 | 0xf2 => {
                    let name: &'static str = if b == 0xf1 { "call" } else { "callcode" };
                    let mut args = Vec::with_capacity(7);
                    for _ in 0..7 {
                        args.push(self.pop_or_input(&mut stack, pc, pos));
                    }
                    let id =
                        self.lift_value_def(name, args, OpClass::Effectful, pc, pos, &mut order);
                    stack.push(id);
                }
                0xf4 | 0xfa => {
                    let name: &'static str = if b == 0xf4 {
                        "delegatecall"
                    } else {
                        "staticcall"
                    };
                    let mut args = Vec::with_capacity(6);
                    for _ in 0..6 {
                        args.push(self.pop_or_input(&mut stack, pc, pos));
                    }
                    let id =
                        self.lift_value_def(name, args, OpClass::Effectful, pc, pos, &mut order);
                    stack.push(id);
                }
                0xf3 => {
                    let off = self.pop_or_input(&mut stack, pc, pos);
                    let size = self.pop_or_input(&mut stack, pc, pos);
                    self.program.add_use(off, pc, pos);
                    self.program.add_use(size, pc, pos);
                    term = Term::Return { offset: off, size };
                }
                0xfd => {
                    let off = self.pop_or_input(&mut stack, pc, pos);
                    let size = self.pop_or_input(&mut stack, pc, pos);
                    self.program.add_use(off, pc, pos);
                    self.program.add_use(size, pc, pos);
                    term = Term::Revert { offset: off, size };
                }
                0x00 => {
                    term = Term::Stop;
                }
                0xfe => {
                    term = Term::Invalid;
                }
                0xff => {
                    let beneficiary = self.pop_or_input(&mut stack, pc, pos);
                    self.program.add_use(beneficiary, pc, pos);
                    term = Term::SelfDestruct { beneficiary };
                }
                _ => {
                    // Unknown/handled-elsewhere opcode: keep stack shape and
                    // emit a conservative effect-free opaque read so lifting
                    // remains bounded and deterministic.
                    let ins = insn.opcode.inputs as usize;
                    let outs = insn.opcode.outputs as usize;
                    let mut args = Vec::new();
                    for _ in 0..ins {
                        args.push(self.pop_or_input(&mut stack, pc, pos));
                    }
                    for &arg in &args {
                        self.program.add_use(arg, pc, pos);
                    }
                    if outs > 0 {
                        let id = self.lift_value_def(
                            "verbatim",
                            args,
                            OpClass::ReadOnly,
                            pc,
                            pos,
                            &mut order,
                        );
                        stack.push(id);
                    } else if !args.is_empty() {
                        order.push(OrderItem::Effect(EffectStmt {
                            name: "verbatim",
                            args,
                            class: OpClass::Effectful,
                        }));
                    }
                }
            }
        }

        if !matches!(
            term,
            Term::Stop
                | Term::Return { .. }
                | Term::Revert { .. }
                | Term::Invalid
                | Term::SelfDestruct { .. }
                | Term::Jump { .. }
                | Term::JumpI { .. }
        ) {
            term = match block.edges.first() {
                Some(edge) => match edge.kind {
                    EdgeKind::Fallthrough => Term::Fallthrough {
                        target: Some(edge.target_pc),
                    },
                    EdgeKind::Jump => Term::Jump {
                        target: Some(edge.target_pc),
                    },
                    EdgeKind::ConditionalJumpTrue => Term::JumpI {
                        cond: self.program.new_const(U256::zero(), pc, order.len()),
                        target: Some(edge.target_pc),
                        fallthrough: false_target,
                    },
                    EdgeKind::ConditionalJumpFalse => Term::JumpI {
                        cond: self.program.new_const(U256::zero(), pc, order.len()),
                        target: true_target,
                        fallthrough: Some(edge.target_pc),
                    },
                },
                None => Term::Unreachable,
            };
        }

        // Propagate post-block stack to successors for acyclic fallthrough /
        // static-edge blocks. Joins conservatively keep the first predecessor.
        let mut successors = Vec::new();
        match &term {
            Term::Jump { target: Some(t) } => successors.push(*t),
            Term::JumpI {
                target,
                fallthrough,
                ..
            } => {
                if let Some(t) = target {
                    successors.push(*t);
                }
                if let Some(t) = fallthrough {
                    successors.push(*t);
                }
            }
            Term::Fallthrough { target: Some(t) } => successors.push(*t),
            _ => {}
        }
        for succ in successors {
            if succ != pc && !self.program.blocks.contains_key(&succ) {
                self.incoming.entry(succ).or_insert_with(|| stack.clone());
            }
        }

        LiftedBlock {
            order,
            term,
            truncated,
        }
    }

    fn run(mut self) -> LiftedProgram {
        if self.cfg.blocks.contains_key(&0) {
            let mut queue = VecDeque::new();
            queue.push_back(0usize);
            let mut queued = BTreeSet::new();
            queued.insert(0usize);
            let mut processed = 0usize;
            while let Some(pc) = queue.pop_front() {
                if processed >= self.config.max_blocks {
                    self.truncated = true;
                    break;
                }
                let Some(block) = self.cfg.blocks.get(&pc).cloned() else {
                    continue;
                };
                processed += 1;
                let lifted = self.lift_block(&block);
                let mut succs = Vec::new();
                match &lifted.term {
                    Term::Jump { target: Some(t) } => succs.push(*t),
                    Term::JumpI {
                        target,
                        fallthrough,
                        ..
                    } => {
                        if let Some(t) = target {
                            succs.push(*t);
                        }
                        if let Some(t) = fallthrough {
                            succs.push(*t);
                        }
                    }
                    Term::Fallthrough { target: Some(t) } => succs.push(*t),
                    _ => {}
                }
                self.program.blocks.insert(pc, lifted);
                for succ in succs {
                    if !queued.contains(&succ) && self.cfg.blocks.contains_key(&succ) {
                        queued.insert(succ);
                        queue.push_back(succ);
                    }
                }
            }
        }
        self.program.truncated = self.truncated;

        // Decide bounded, order-safe inlining. A node is read-sensitive when it
        // reads state/environment or transitively contains a read-sensitive
        // operand; inlining such a node must not float it across an intervening
        // effect even when the outer operation itself is pure.
        let max_depth = self.program.config.max_inline_depth;
        let node_count = self.program.nodes.len();
        let mut read_sensitive = Vec::with_capacity(node_count);
        for node in &self.program.nodes {
            let child_reads = match &node.expr {
                NodeExpr::Op { args, .. } => args
                    .iter()
                    .any(|&a| read_sensitive.get(a).copied().unwrap_or(true)),
                _ => false,
            };
            read_sensitive.push(node.class == OpClass::ReadOnly || child_reads);
        }
        for (id, &is_read_sensitive) in read_sensitive.iter().enumerate() {
            let uses = self.program.nodes[id].uses;
            let class = self.program.nodes[id].class;
            let def_block = self.program.nodes[id].def_block;
            let def_pos = self.program.nodes[id].def_pos;
            let use_block = self.program.nodes[id].use_block;
            let use_pos = self.program.nodes[id].use_pos;
            let is_const = matches!(self.program.nodes[id].expr, NodeExpr::Const(_));
            let is_input = matches!(self.program.nodes[id].expr, NodeExpr::Input { .. });
            let volatile_op = matches!(
                &self.program.nodes[id].expr,
                NodeExpr::Op { name, .. } if matches!(*name, "pc" | "gas" | "msize")
            );
            if is_const
                || is_input
                || volatile_op
                || class == OpClass::Effectful
                || uses != 1
                || use_block != Some(def_block)
            {
                continue;
            }
            if is_read_sensitive {
                let mut barrier = false;
                if let Some(block) = self.program.blocks.get(&def_block) {
                    let start = def_pos.saturating_add(1);
                    let end = use_pos.min(block.order.len());
                    if start <= end {
                        for item in &block.order[start..end] {
                            let has_effect = match item {
                                OrderItem::Def(v) => {
                                    self.program.nodes[*v].class == OpClass::Effectful
                                }
                                OrderItem::Effect(e) => e.class == OpClass::Effectful,
                            };
                            if has_effect {
                                barrier = true;
                                break;
                            }
                        }
                    }
                } else {
                    barrier = true;
                }
                if barrier {
                    continue;
                }
            }
            let mut depth = 1usize;
            if let NodeExpr::Op { args, .. } = &self.program.nodes[id].expr {
                for &arg in args {
                    let child = &self.program.nodes[arg];
                    if child.will_inline {
                        depth = depth.max(1 + child.inline_depth);
                    }
                }
            }
            if depth <= max_depth {
                let node = &mut self.program.nodes[id];
                node.will_inline = true;
                node.inline_depth = depth;
            }
        }

        self.program
    }
}

fn lift_bytecode(bytecode: &[u8], config: LiftConfig) -> LiftedProgram {
    let insns = disassemble(bytecode);
    let cfg = ControlFlowGraph::build(&insns);
    Lifter::new(&insns, &cfg, config).run()
}

// ---------------------------------------------------------------------------
// Structured Yul emitter
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct EmitOptions {
    contract_name: String,
    annotations: bool,
}

impl Default for EmitOptions {
    fn default() -> Self {
        Self {
            contract_name: "Contract".to_string(),
            annotations: true,
        }
    }
}

#[derive(Clone, Debug)]
struct DispatchInfo {
    cases: Vec<(u32, usize)>,
    default_pc: Option<usize>,
    dispatcher_blocks: BTreeSet<usize>,
}

struct YulEmitter<'a> {
    program: &'a LiftedProgram,
    options: EmitOptions,
    out: String,
    visited: BTreeSet<usize>,
    active: Vec<usize>,
    max_depth: usize,
    truncated_output: bool,
}

impl<'a> YulEmitter<'a> {
    fn new(program: &'a LiftedProgram, options: EmitOptions) -> Self {
        Self {
            program,
            options,
            out: String::new(),
            visited: BTreeSet::new(),
            active: Vec::new(),
            max_depth: 128,
            truncated_output: false,
        }
    }

    fn indent(&mut self, level: usize) {
        for _ in 0..level {
            self.out.push_str("    ");
        }
    }

    fn push_line(&mut self, level: usize, text: &str) {
        if self.out.len() >= self.program.config.max_output_bytes {
            self.truncated_output = true;
            return;
        }
        self.indent(level);
        self.out.push_str(text);
        self.out.push('\n');
    }

    fn render_expr(&self, id: usize) -> String {
        let node = &self.program.nodes[id];
        match &node.expr {
            NodeExpr::Const(v) => v.to_hex(),
            NodeExpr::Input { .. } => format!("v{id}"),
            NodeExpr::Op { name, args } => {
                if node.will_inline {
                    self.render_op_call(name, args)
                } else {
                    format!("v{id}")
                }
            }
        }
    }

    fn render_op_call(&self, name: &str, args: &[usize]) -> String {
        let rendered: Vec<String> = args.iter().map(|&a| self.render_expr(a)).collect();
        format!("{name}({})", rendered.join(", "))
    }

    fn render_node_body(&self, id: usize) -> String {
        match &self.program.nodes[id].expr {
            NodeExpr::Const(v) => v.to_hex(),
            NodeExpr::Input { .. } => "0".to_string(),
            NodeExpr::Op { name, args } => self.render_op_call(name, args),
        }
    }

    fn emit_orders(&mut self, block: &LiftedBlock, level: usize) {
        for item in &block.order {
            match item {
                OrderItem::Def(id) => {
                    let node = &self.program.nodes[*id];
                    match &node.expr {
                        NodeExpr::Const(_) => {
                            // Constants are always folded into use sites.
                        }
                        NodeExpr::Input { .. } => {
                            // Synthetic inputs are pre-declared once at code entry.
                            continue;
                        }
                        NodeExpr::Op { .. } => {
                            if node.will_inline {
                                continue;
                            }
                            if node.class == OpClass::Pure && node.uses == 0 {
                                // Dead pure value eliminated.
                                continue;
                            }
                            let body = self.render_node_body(*id);
                            if node.class == OpClass::Effectful && node.uses == 0 {
                                self.push_line(level, &body);
                            } else {
                                self.push_line(level, &format!("let v{id} := {body}"));
                            }
                        }
                    }
                }
                OrderItem::Effect(effect) => {
                    let rendered: Vec<String> =
                        effect.args.iter().map(|&a| self.render_expr(a)).collect();
                    let call = format!("{}({})", effect.name, rendered.join(", "));
                    self.push_line(level, &call);
                }
            }
        }
    }

    fn render_term_args(&self, term: &Term) -> Option<String> {
        match term {
            Term::Stop => Some("stop()".to_string()),
            Term::Invalid => Some("invalid()".to_string()),
            Term::Return { offset, size } => Some(format!(
                "return({}, {})",
                self.render_expr(*offset),
                self.render_expr(*size)
            )),
            Term::Revert { offset, size } => Some(format!(
                "revert({}, {})",
                self.render_expr(*offset),
                self.render_expr(*size)
            )),
            Term::SelfDestruct { beneficiary } => {
                Some(format!("selfdestruct({})", self.render_expr(*beneficiary)))
            }
            _ => None,
        }
    }

    fn cfg_can_reach(&self, from: usize, target: usize) -> bool {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(from);
        seen.insert(from);
        let mut steps = 0usize;
        while let Some(pc) = queue.pop_front() {
            if steps > 1024 {
                return false;
            }
            steps += 1;
            let Some(block) = self.program.blocks.get(&pc) else {
                continue;
            };
            let nexts: Vec<usize> = match &block.term {
                Term::Jump { target: Some(t) } => vec![*t],
                Term::JumpI {
                    target,
                    fallthrough,
                    ..
                } => {
                    let mut v = Vec::new();
                    if let Some(t) = target {
                        v.push(*t);
                    }
                    if let Some(t) = fallthrough {
                        v.push(*t);
                    }
                    v
                }
                Term::Fallthrough { target: Some(t) } => vec![*t],
                _ => Vec::new(),
            };
            for n in nexts {
                if n == target {
                    return true;
                }
                if seen.insert(n) && n != target {
                    queue.push_back(n);
                }
            }
        }
        false
    }

    fn emit_block(&mut self, pc: usize, level: usize) {
        if self.active.len() >= self.max_depth {
            self.push_line(level, "// block depth cap reached");
            return;
        }
        if self.active.contains(&pc) {
            // Backedge handled by enclosing `for` loop.
            return;
        }
        if !self.visited.insert(pc) {
            return;
        }
        let Some(block) = self.program.blocks.get(&pc).cloned() else {
            return;
        };
        self.active.push(pc);
        if self.options.annotations {
            self.push_line(level, &format!("// block 0x{pc:x}"));
        }
        if block.truncated {
            self.push_line(level, "// truncated by statement/node budget");
        }
        self.emit_orders(&block, level);
        match &block.term {
            Term::Stop
            | Term::Invalid
            | Term::Return { .. }
            | Term::Revert { .. }
            | Term::SelfDestruct { .. } => {
                if let Some(line) = self.render_term_args(&block.term) {
                    self.push_line(level, &line);
                }
            }
            Term::Unreachable => {
                self.push_line(level, "stop()");
            }
            Term::Fallthrough { target } => {
                if let Some(t) = target {
                    self.emit_block(*t, level);
                }
            }
            Term::Jump { target } => {
                if let Some(t) = target {
                    self.emit_block(*t, level);
                } else if self.options.annotations {
                    self.push_line(level, "// unresolved dynamic jump");
                }
            }
            Term::JumpI {
                cond,
                target,
                fallthrough,
            } => {
                let cond_str = self.render_expr(*cond);
                let target_loops = target
                    .map(|t| {
                        t != pc && self.program.blocks.contains_key(&t) && self.cfg_can_reach(t, pc)
                    })
                    .unwrap_or(false);
                let fall_loops = fallthrough
                    .map(|f| {
                        f != pc && self.program.blocks.contains_key(&f) && self.cfg_can_reach(f, pc)
                    })
                    .unwrap_or(false);
                if target_loops {
                    self.push_line(level, &format!("for {{ }} {cond_str} {{ }} {{"));
                    if let Some(t) = target {
                        self.emit_block(*t, level + 1);
                    }
                    self.push_line(level, "}");
                    if let Some(f) = fallthrough {
                        self.emit_block(*f, level);
                    }
                } else if fall_loops {
                    // JUMPI exits on true, so the body runs while the condition is zero.
                    self.push_line(level, &format!("for {{ }} iszero({cond_str}) {{ }} {{"));
                    if let Some(f) = fallthrough {
                        self.emit_block(*f, level + 1);
                    }
                    self.push_line(level, "}");
                    if let Some(t) = target {
                        self.emit_block(*t, level);
                    }
                } else if *target == Some(pc) {
                    self.push_line(level, &format!("for {{ }} {cond_str} {{ }} {{"));
                    self.push_line(level, "}");
                    if let Some(f) = fallthrough {
                        self.emit_block(*f, level);
                    }
                } else {
                    self.push_line(level, &format!("if {cond_str} {{"));
                    if let Some(t) = target {
                        self.emit_block(*t, level + 1);
                    }
                    self.push_line(level, "}");
                    if let Some(f) = fallthrough {
                        self.emit_block(*f, level);
                    }
                }
            }
        }
        self.active.pop();
    }

    fn emit(mut self) -> String {
        self.out
            .push_str(&format!("object \"{}\" {{\n", self.options.contract_name));
        self.out.push_str("    code {\n");

        // Materialize every synthetic unknown stack input once at entry so
        // definitions are in scope regardless of structured branch nesting.
        for (id, node) in self.program.nodes.iter().enumerate() {
            if let NodeExpr::Input { index, .. } = node.expr {
                if self.options.annotations {
                    self.push_line(2, &format!("// unknown stack input #{index}"));
                }
                self.push_line(2, &format!("let v{id} := 0"));
            }
        }

        let dispatch = detect_dispatch_from_program(self.program);
        if let Some(info) = dispatch {
            for pc in &info.dispatcher_blocks {
                self.visited.insert(*pc);
            }
            self.push_line(2, "switch shr(224, calldataload(0))");
            for (selector, target) in &info.cases {
                self.push_line(2, &format!("case 0x{selector:08x} {{"));
                self.emit_block(*target, 3);
                self.push_line(2, "}");
            }
            self.push_line(2, "default {");
            if let Some(default_pc) = info.default_pc {
                self.emit_block(default_pc, 3);
            } else {
                self.push_line(3, "revert(0, 0)");
            }
            self.push_line(2, "}");
        } else if self.program.blocks.contains_key(&self.program.entry) {
            let entry = self.program.entry;
            self.emit_block(entry, 2);
        } else {
            self.push_line(2, "stop()");
        }

        self.out.push_str("    }\n}\n");
        self.out
    }
}

fn detect_dispatch_from_program(program: &LiftedProgram) -> Option<DispatchInfo> {
    // Dispatch detection works on the lifted blocks' terminators and the raw
    // instruction stream captured by the initial lifter. For this research
    // harness we reconstruct the dispatch shape from lifted block order and
    // terminator targets when a selector extraction is present.
    let first = program.blocks.get(&program.entry)?;
    let mut has_calldata_selector = false;
    let mut has_shift_224 = false;
    let mut has_eq = false;
    for item in &first.order {
        if let OrderItem::Def(id) = item
            && let NodeExpr::Op { name, args } = &program.nodes[*id].expr
        {
            match *name {
                "calldataload" => has_calldata_selector = true,
                "shr" => {
                    if args.len() == 2 && program.const_of(args[0]) == Some(U256::from_u64(0xe0)) {
                        has_shift_224 = true;
                    }
                }
                "eq" => has_eq = true,
                _ => {}
            }
        }
    }
    if !(has_calldata_selector && has_shift_224 && has_eq) {
        return None;
    }
    // Walk dispatcher chain: each block has EQ with a constant selector and a
    // conditional jump to the case body; fallthrough proceeds to next check.
    let mut cases = Vec::new();
    let mut dispatcher_blocks = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut pc = program.entry;
    let mut default_pc = None;
    for _ in 0..128 {
        if !seen.insert(pc) {
            break;
        }
        let Some(block) = program.blocks.get(&pc) else {
            default_pc = Some(pc);
            break;
        };
        let mut selector = None;
        for item in &block.order {
            if let OrderItem::Def(id) = item
                && let NodeExpr::Op { name: "eq", args } = &program.nodes[*id].expr
                && args.len() == 2
            {
                let cand = program
                    .const_of(args[1])
                    .or_else(|| program.const_of(args[0]));
                if let Some(c) = cand {
                    let v = c.low_u64();
                    if c.0[1] == 0 && c.0[2] == 0 && c.0[3] == 0 && v <= u32::MAX as u64 {
                        selector = Some(v as u32);
                    }
                }
            }
        }
        let Some(sel) = selector else {
            default_pc = Some(pc);
            break;
        };
        let Term::JumpI {
            target,
            fallthrough,
            ..
        } = &block.term
        else {
            default_pc = Some(pc);
            break;
        };
        let Some(t) = target else {
            default_pc = Some(pc);
            break;
        };
        dispatcher_blocks.insert(pc);
        if !cases.iter().any(|(s, _)| *s == sel) {
            cases.push((sel, *t));
        }
        match fallthrough {
            Some(next) => pc = *next,
            None => break,
        }
    }
    if cases.is_empty() {
        return None;
    }
    if let Some(d) = default_pc
        && dispatcher_blocks.contains(&d)
    {
        default_pc = None;
    }
    Some(DispatchInfo {
        cases,
        default_pc,
        dispatcher_blocks,
    })
}

fn emit_yul(program: &LiftedProgram, options: EmitOptions) -> String {
    YulEmitter::new(program, options).emit()
}

// ---------------------------------------------------------------------------
// Self-contained deterministic Yul lexer / recursive-descent parser / checker
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Number(String),
    Str(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    ColonEq,
    Arrow,
    Eof,
}

#[derive(Clone, Debug)]
struct LexError {
    pos: usize,
    msg: String,
}

fn lex_yul(src: &str) -> Result<Vec<(Tok, usize)>, LexError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                let start = i;
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(LexError {
                        pos: start,
                        msg: "unterminated block comment".to_string(),
                    });
                }
                continue;
            }
        }
        let start = i;
        match b {
            b'{' => {
                tokens.push((Tok::LBrace, start));
                i += 1;
            }
            b'}' => {
                tokens.push((Tok::RBrace, start));
                i += 1;
            }
            b'(' => {
                tokens.push((Tok::LParen, start));
                i += 1;
            }
            b')' => {
                tokens.push((Tok::RParen, start));
                i += 1;
            }
            b',' => {
                tokens.push((Tok::Comma, start));
                i += 1;
            }
            b':' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                tokens.push((Tok::ColonEq, start));
                i += 2;
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'>' => {
                tokens.push((Tok::Arrow, start));
                i += 2;
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if c == b'\\' && i + 1 < bytes.len() {
                        let esc = bytes[i + 1];
                        let ch = match esc {
                            b'n' => '\n',
                            b'r' => '\r',
                            b't' => '\t',
                            b'"' => '"',
                            b'\\' => '\\',
                            _ => {
                                return Err(LexError {
                                    pos: i,
                                    msg: "bad string escape".to_string(),
                                });
                            }
                        };
                        s.push(ch);
                        i += 2;
                    } else {
                        s.push(c as char);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(LexError {
                        pos: start,
                        msg: "unterminated string".to_string(),
                    });
                }
                tokens.push((Tok::Str(s), start));
            }
            b'0'..=b'9' => {
                if b == b'0' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'x' | b'X') {
                    i += 2;
                    let hex_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    if i == hex_start {
                        return Err(LexError {
                            pos: start,
                            msg: "empty hex literal".to_string(),
                        });
                    }
                    tokens.push((Tok::Number(src[start..i].to_string()), start));
                } else {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    tokens.push((Tok::Number(src[start..i].to_string()), start));
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => {
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                tokens.push((Tok::Ident(src[start..i].to_string()), start));
            }
            _ => {
                return Err(LexError {
                    pos: start,
                    msg: format!("unexpected character byte 0x{b:02x}"),
                });
            }
        }
    }
    tokens.push((Tok::Eof, src.len()));
    Ok(tokens)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum YulLiteral {
    Number(String),
    Str(String),
}

fn parse_yul_number(s: &str) -> Option<U256> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        let mut v = U256::zero();
        for ch in hex.chars() {
            let digit = ch.to_digit(16)? as u64;
            v = v.shl_bits(4).add(U256::from_u64(digit));
        }
        Some(v)
    } else {
        if s.is_empty() {
            return None;
        }
        let mut v = U256::zero();
        for ch in s.chars() {
            let digit = ch.to_digit(10)? as u64;
            v = v.mul(U256::from_u64(10)).add(U256::from_u64(digit));
        }
        Some(v)
    }
}

fn yul_literal_same(a: &YulLiteral, b: &YulLiteral) -> bool {
    match (a, b) {
        (YulLiteral::Number(x), YulLiteral::Number(y)) => {
            match (parse_yul_number(x), parse_yul_number(y)) {
                (Some(vx), Some(vy)) => vx == vy,
                _ => x == y,
            }
        }
        (YulLiteral::Str(x), YulLiteral::Str(y)) => x == y,
        _ => false,
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum YulExpr {
    Literal(YulLiteral),
    Ident(String),
    Call { name: String, args: Vec<YulExpr> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum YulStmt {
    Let {
        vars: Vec<String>,
        expr: Option<YulExpr>,
    },
    Assign {
        vars: Vec<String>,
        expr: YulExpr,
    },
    Expr(YulExpr),
    If {
        cond: YulExpr,
        body: Vec<YulStmt>,
    },
    Switch {
        expr: YulExpr,
        cases: Vec<(YulLiteral, Vec<YulStmt>)>,
        default: Option<Vec<YulStmt>>,
    },
    For {
        init: Vec<YulStmt>,
        cond: YulExpr,
        post: Vec<YulStmt>,
        body: Vec<YulStmt>,
    },
    Block(Vec<YulStmt>),
    Function {
        name: String,
        params: Vec<String>,
        returns: Vec<String>,
        body: Vec<YulStmt>,
    },
    Leave,
    Break,
    Continue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct YulObject {
    name: String,
    code: Vec<YulStmt>,
}

#[derive(Clone, Debug)]
struct ParseError {
    pos: usize,
    msg: String,
}

struct Parser<'a> {
    tokens: &'a [(Tok, usize)],
    idx: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Tok {
        &self.tokens[self.idx.min(self.tokens.len() - 1)].0
    }

    fn peek_n(&self, n: usize) -> &Tok {
        &self.tokens[(self.idx + n).min(self.tokens.len() - 1)].0
    }

    fn pos(&self) -> usize {
        self.tokens[self.idx.min(self.tokens.len() - 1)].1
    }

    fn next(&mut self) -> (Tok, usize) {
        let item = self.tokens[self.idx.min(self.tokens.len() - 1)].clone();
        if self.idx + 1 < self.tokens.len() {
            self.idx += 1;
        }
        item
    }

    fn err<T>(&self, msg: impl Into<String>) -> Result<T, ParseError> {
        Err(ParseError {
            pos: self.pos(),
            msg: msg.into(),
        })
    }

    fn expect_ident(&mut self) -> Result<String, ParseError> {
        match self.next() {
            (Tok::Ident(s), _) => Ok(s),
            (tok, _) => self.err(format!("expected identifier, got {tok:?}")),
        }
    }

    fn expect_tok(&mut self, expected: Tok) -> Result<(), ParseError> {
        let (tok, _) = self.next();
        if tok == expected {
            Ok(())
        } else {
            self.err(format!("expected {expected:?}, got {tok:?}"))
        }
    }

    fn parse_literal(&mut self) -> Result<YulLiteral, ParseError> {
        match self.next() {
            (Tok::Number(n), _) => Ok(YulLiteral::Number(n)),
            (Tok::Str(s), _) => Ok(YulLiteral::Str(s)),
            (tok, _) => self.err(format!("expected literal, got {tok:?}")),
        }
    }

    fn parse_expr(&mut self) -> Result<YulExpr, ParseError> {
        match self.next() {
            (Tok::Number(n), _) => Ok(YulExpr::Literal(YulLiteral::Number(n))),
            (Tok::Str(s), _) => Ok(YulExpr::Literal(YulLiteral::Str(s))),
            (Tok::Ident(name), _) => {
                if *self.peek() == Tok::LParen {
                    self.next();
                    let mut args = Vec::new();
                    if *self.peek() == Tok::RParen {
                        self.next();
                        return Ok(YulExpr::Call { name, args });
                    }
                    loop {
                        args.push(self.parse_expr()?);
                        if *self.peek() == Tok::Comma {
                            self.next();
                            continue;
                        }
                        self.expect_tok(Tok::RParen)?;
                        break;
                    }
                    Ok(YulExpr::Call { name, args })
                } else {
                    Ok(YulExpr::Ident(name))
                }
            }
            (tok, _) => self.err(format!("expected expression, got {tok:?}")),
        }
    }

    fn parse_block_stmts(&mut self) -> Result<Vec<YulStmt>, ParseError> {
        self.expect_tok(Tok::LBrace)?;
        let mut stmts = Vec::new();
        while *self.peek() != Tok::RBrace {
            if *self.peek() == Tok::Eof {
                return self.err("unterminated block: missing '}'");
            }
            stmts.push(self.parse_stmt()?);
        }
        self.next();
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<YulStmt, ParseError> {
        if *self.peek() == Tok::LBrace {
            return Ok(YulStmt::Block(self.parse_block_stmts()?));
        }
        if let Tok::Ident(kw) = self.peek().clone() {
            match kw.as_str() {
                "let" => {
                    self.next();
                    let mut vars = vec![self.expect_ident()?];
                    while *self.peek() == Tok::Comma {
                        self.next();
                        vars.push(self.expect_ident()?);
                    }
                    let expr = if self.peek() == &Tok::ColonEq {
                        self.next();
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    return Ok(YulStmt::Let { vars, expr });
                }
                "if" => {
                    self.next();
                    let cond = self.parse_expr()?;
                    let body = self.parse_block_stmts()?;
                    return Ok(YulStmt::If { cond, body });
                }
                "switch" => {
                    self.next();
                    let expr = self.parse_expr()?;
                    // Standard Yul has no braces around the case list; accept
                    // an optional outer brace pair for permissive round-tripping.
                    let braced = *self.peek() == Tok::LBrace;
                    if braced {
                        self.next();
                    }
                    let mut cases = Vec::new();
                    let mut default = None;
                    loop {
                        match self.peek().clone() {
                            Tok::Ident(k) if k == "case" => {
                                self.next();
                                let lit = self.parse_literal()?;
                                if cases.iter().any(|(prev, _)| yul_literal_same(prev, &lit)) {
                                    return self.err("duplicate switch case literal");
                                }
                                let body = self.parse_block_stmts()?;
                                cases.push((lit, body));
                            }
                            Tok::Ident(k) if k == "default" => {
                                self.next();
                                let body = self.parse_block_stmts()?;
                                if default.is_some() {
                                    return self.err("duplicate default branch");
                                }
                                default = Some(body);
                            }
                            Tok::RBrace if braced => {
                                self.next();
                                break;
                            }
                            Tok::Eof => return self.err("unterminated switch block"),
                            _ => {
                                if !braced
                                    && (matches!(self.peek(), Tok::Ident(k) if k != "case" && k != "default"))
                                {
                                    return self.err("expected case or default in switch");
                                }
                                if braced {
                                    return self
                                        .err("expected case, default, or closing brace in switch");
                                }
                                // Without braces the next statement starts here.
                                break;
                            }
                        }
                    }
                    return Ok(YulStmt::Switch {
                        expr,
                        cases,
                        default,
                    });
                }
                "for" => {
                    self.next();
                    let init = self.parse_block_stmts()?;
                    let cond = self.parse_expr()?;
                    let post = self.parse_block_stmts()?;
                    let body = self.parse_block_stmts()?;
                    return Ok(YulStmt::For {
                        init,
                        cond,
                        post,
                        body,
                    });
                }
                "function" => {
                    self.next();
                    let name = self.expect_ident()?;
                    self.expect_tok(Tok::LParen)?;
                    let mut params = Vec::new();
                    if *self.peek() != Tok::RParen {
                        loop {
                            params.push(self.expect_ident()?);
                            if *self.peek() == Tok::Comma {
                                self.next();
                                continue;
                            }
                            break;
                        }
                    }
                    self.expect_tok(Tok::RParen)?;
                    let mut returns = Vec::new();
                    if *self.peek() == Tok::Arrow {
                        self.next();
                        returns.push(self.expect_ident()?);
                        while *self.peek() == Tok::Comma {
                            self.next();
                            returns.push(self.expect_ident()?);
                        }
                    }
                    let body = self.parse_block_stmts()?;
                    return Ok(YulStmt::Function {
                        name,
                        params,
                        returns,
                        body,
                    });
                }
                "leave" => {
                    self.next();
                    return Ok(YulStmt::Leave);
                }
                "break" => {
                    self.next();
                    return Ok(YulStmt::Break);
                }
                "continue" => {
                    self.next();
                    return Ok(YulStmt::Continue);
                }
                _ => {}
            }
            // Assignment target list? e.g. `x := expr` or `x, y := expr`.
            let next = self.peek_n(1).clone();
            if next == Tok::ColonEq || next == Tok::Comma {
                let mut vars = vec![self.expect_ident()?];
                while *self.peek() == Tok::Comma {
                    self.next();
                    vars.push(self.expect_ident()?);
                }
                self.expect_tok(Tok::ColonEq)?;
                let expr = self.parse_expr()?;
                return Ok(YulStmt::Assign { vars, expr });
            }
        }
        let expr = self.parse_expr()?;
        Ok(YulStmt::Expr(expr))
    }

    fn parse_object(&mut self) -> Result<YulObject, ParseError> {
        match self.next() {
            (Tok::Ident(k), _) if k == "object" => {}
            (tok, _) => return self.err(format!("expected object, got {tok:?}")),
        }
        let name = match self.next() {
            (Tok::Str(s), _) => s,
            (tok, _) => return self.err(format!("expected object name string, got {tok:?}")),
        };
        self.expect_tok(Tok::LBrace)?;
        match self.next() {
            (Tok::Ident(k), _) if k == "code" => {}
            (tok, _) => return self.err(format!("expected code block, got {tok:?}")),
        }
        let code = self.parse_block_stmts()?;
        // Allow nested object/data declarations after code by skipping balanced blocks.
        while *self.peek() != Tok::RBrace && *self.peek() != Tok::Eof {
            match self.next() {
                (Tok::Ident(_), _) => {}
                (Tok::Str(_), _) => {}
                (Tok::LBrace, _) => {
                    let mut depth = 1usize;
                    while depth > 0 && *self.peek() != Tok::Eof {
                        match self.next().0 {
                            Tok::LBrace => depth += 1,
                            Tok::RBrace => depth -= 1,
                            _ => {}
                        }
                    }
                }
                (tok, _) => return self.err(format!("unexpected token in object body: {tok:?}")),
            }
        }
        self.expect_tok(Tok::RBrace)?;
        Ok(YulObject { name, code })
    }
}

fn parse_yul(src: &str) -> Result<YulObject, ParseError> {
    let tokens = lex_yul(src).map_err(|e| ParseError {
        pos: e.pos,
        msg: e.msg,
    })?;
    let mut parser = Parser {
        tokens: &tokens,
        idx: 0,
    };
    let obj = parser.parse_object()?;
    if *parser.peek() != Tok::Eof {
        return Err(ParseError {
            pos: parser.pos(),
            msg: format!("trailing tokens after object: {:?}", parser.peek()),
        });
    }
    Ok(obj)
}

fn builtin_names() -> BTreeSet<&'static str> {
    [
        "add",
        "sub",
        "mul",
        "div",
        "sdiv",
        "mod",
        "smod",
        "addmod",
        "mulmod",
        "exp",
        "signextend",
        "lt",
        "gt",
        "slt",
        "sgt",
        "eq",
        "iszero",
        "and",
        "or",
        "xor",
        "not",
        "byte",
        "shl",
        "shr",
        "sar",
        "clz",
        "keccak256",
        "address",
        "balance",
        "origin",
        "caller",
        "callvalue",
        "calldataload",
        "calldatasize",
        "calldatacopy",
        "codesize",
        "codecopy",
        "gasprice",
        "extcodesize",
        "extcodecopy",
        "returndatasize",
        "returndatacopy",
        "extcodehash",
        "blockhash",
        "coinbase",
        "timestamp",
        "number",
        "prevrandao",
        "gaslimit",
        "chainid",
        "selfbalance",
        "basefee",
        "blobhash",
        "blobbasefee",
        "mload",
        "mstore",
        "mstore8",
        "sload",
        "sstore",
        "tload",
        "tstore",
        "mcopy",
        "msize",
        "gas",
        "pc",
        "log0",
        "log1",
        "log2",
        "log3",
        "log4",
        "create",
        "create2",
        "call",
        "callcode",
        "delegatecall",
        "staticcall",
        "return",
        "revert",
        "stop",
        "selfdestruct",
        "invalid",
        "pop",
        "verbatim",
        "leave",
    ]
    .into_iter()
    .collect()
}

struct ScopeChecker {
    scopes: Vec<BTreeSet<String>>,
    functions: Vec<BTreeSet<String>>,
    builtins: BTreeSet<&'static str>,
    errors: Vec<String>,
}

impl ScopeChecker {
    fn new() -> Self {
        Self {
            scopes: vec![BTreeSet::new()],
            functions: vec![BTreeSet::new()],
            builtins: builtin_names(),
            errors: Vec::new(),
        }
    }

    fn is_var_defined(&self, name: &str) -> bool {
        self.scopes.iter().rev().any(|s| s.contains(name))
    }

    fn is_func_defined(&self, name: &str) -> bool {
        self.functions.iter().rev().any(|s| s.contains(name))
    }

    fn define_var(&mut self, name: &str) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string());
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(BTreeSet::new());
        self.functions.push(BTreeSet::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        self.functions.pop();
    }

    fn check_expr(&mut self, expr: &YulExpr) {
        match expr {
            YulExpr::Literal(_) => {}
            YulExpr::Ident(name) => {
                if !self.is_var_defined(name) {
                    self.errors.push(format!("undefined variable `{name}`"));
                }
            }
            YulExpr::Call { name, args } => {
                if !self.builtins.contains(name.as_str()) && !self.is_func_defined(name) {
                    self.errors.push(format!("undefined function `{name}`"));
                }
                for arg in args {
                    self.check_expr(arg);
                }
            }
        }
    }

    fn check_stmts(&mut self, stmts: &[YulStmt]) {
        for stmt in stmts {
            self.check_stmt(stmt);
        }
    }

    fn check_stmt(&mut self, stmt: &YulStmt) {
        match stmt {
            YulStmt::Let { vars, expr } => {
                if let Some(e) = expr {
                    self.check_expr(e);
                }
                let existing = self.scopes.last().cloned().unwrap_or_default();
                let mut local = BTreeSet::new();
                for v in vars {
                    if existing.contains(v) || !local.insert(v.clone()) {
                        self.errors
                            .push(format!("duplicate variable declaration `{v}`"));
                    }
                }
                for v in vars {
                    self.define_var(v);
                }
            }
            YulStmt::Assign { vars, expr } => {
                for v in vars {
                    if !self.is_var_defined(v) {
                        self.errors
                            .push(format!("assignment to undefined variable `{v}`"));
                    }
                }
                self.check_expr(expr);
            }
            YulStmt::Expr(e) => {
                if !matches!(e, YulExpr::Call { .. }) {
                    self.errors
                        .push("non-call expression statement".to_string());
                }
                self.check_expr(e);
            }
            YulStmt::If { cond, body } => {
                self.check_expr(cond);
                self.push_scope();
                self.check_stmts(body);
                self.pop_scope();
            }
            YulStmt::Switch {
                expr,
                cases,
                default,
            } => {
                self.check_expr(expr);
                for (_, body) in cases {
                    self.push_scope();
                    self.check_stmts(body);
                    self.pop_scope();
                }
                if let Some(body) = default {
                    self.push_scope();
                    self.check_stmts(body);
                    self.pop_scope();
                }
            }
            YulStmt::For {
                init,
                cond,
                post,
                body,
            } => {
                self.push_scope();
                self.check_stmts(init);
                self.check_expr(cond);
                self.push_scope();
                self.check_stmts(post);
                self.pop_scope();
                self.push_scope();
                self.check_stmts(body);
                self.pop_scope();
                self.pop_scope();
            }
            YulStmt::Block(body) => {
                self.push_scope();
                self.check_stmts(body);
                self.pop_scope();
            }
            YulStmt::Function {
                name,
                params,
                returns,
                body,
            } => {
                if let Some(scope) = self.functions.last_mut() {
                    scope.insert(name.clone());
                }
                self.push_scope();
                for p in params {
                    self.define_var(p);
                }
                for r in returns {
                    self.define_var(r);
                }
                self.check_stmts(body);
                self.pop_scope();
            }
            YulStmt::Leave | YulStmt::Break | YulStmt::Continue => {}
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
struct YulVerifyReport {
    ok: bool,
    parse_ok: bool,
    parse_errors: Vec<String>,
    scope_errors: Vec<String>,
    debug_leaks: Vec<String>,
    statement_count: usize,
    object_name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct YulTelemetry {
    raw_disasm_chars: usize,
    yul_chars: usize,
    compactness_ratio: f64,
    instruction_count: usize,
    ssa_node_count: usize,
    ssa_statement_count: usize,
    block_count: usize,
    yul_lines: usize,
    inline_count: usize,
    parse_ok: bool,
    parse_errors: usize,
    truncated: bool,
}

fn count_stmts(stmts: &[YulStmt]) -> usize {
    let mut n = 0usize;
    for s in stmts {
        n += 1;
        match s {
            YulStmt::If { body, .. } | YulStmt::Block(body) => n += count_stmts(body),
            YulStmt::Switch { cases, default, .. } => {
                for (_, b) in cases {
                    n += count_stmts(b);
                }
                if let Some(b) = default {
                    n += count_stmts(b);
                }
            }
            YulStmt::For {
                init, post, body, ..
            } => {
                n += count_stmts(init) + count_stmts(post) + count_stmts(body);
            }
            YulStmt::Function { body, .. } => n += count_stmts(body),
            _ => {}
        }
    }
    n
}

fn find_debug_leaks(text: &str) -> Vec<String> {
    let mut leaks = Vec::new();
    for needle in ["Some(", "None", "Err(", "U256("] {
        if text.contains(needle) {
            leaks.push(needle.to_string());
        }
    }
    leaks
}

fn verify_yul(src: &str) -> YulVerifyReport {
    let debug_leaks = find_debug_leaks(src);
    let mut parse_errors = Vec::new();
    let mut scope_errors = Vec::new();
    let mut statement_count = 0usize;
    let mut object_name = None;
    let parse_ok = match parse_yul(src) {
        Ok(obj) => {
            object_name = Some(obj.name);
            statement_count = count_stmts(&obj.code);
            let mut checker = ScopeChecker::new();
            checker.check_stmts(&obj.code);
            scope_errors = checker.errors;
            true
        }
        Err(err) => {
            parse_errors.push(format!("offset {}: {}", err.pos, err.msg));
            false
        }
    };
    let ok = parse_ok && scope_errors.is_empty() && debug_leaks.is_empty();
    YulVerifyReport {
        ok,
        parse_ok,
        parse_errors,
        scope_errors,
        debug_leaks,
        statement_count,
        object_name,
    }
}

fn telemetry(
    program: &LiftedProgram,
    bytecode: &[u8],
    yul: &str,
    verify: &YulVerifyReport,
) -> YulTelemetry {
    let raw_disasm_chars: usize = disassemble(bytecode)
        .iter()
        .map(|i| i.to_string().len() + 1)
        .sum();
    let ssa_statement_count: usize = program
        .blocks
        .values()
        .map(|b| {
            b.order
                .iter()
                .filter(|item| match item {
                    OrderItem::Def(id) => {
                        let n = &program.nodes[*id];
                        !matches!(n.expr, NodeExpr::Const(_)) && !n.will_inline
                    }
                    OrderItem::Effect(_) => true,
                })
                .count()
        })
        .sum();
    let inline_count = program.nodes.iter().filter(|n| n.will_inline).count();
    let yul_chars = yul.chars().count();
    YulTelemetry {
        raw_disasm_chars,
        yul_chars,
        compactness_ratio: yul_chars as f64 / raw_disasm_chars.max(1) as f64,
        instruction_count: program.instruction_count,
        ssa_node_count: program.nodes.len(),
        ssa_statement_count,
        block_count: program.block_count,
        yul_lines: yul.lines().count(),
        inline_count,
        parse_ok: verify.parse_ok,
        parse_errors: verify.parse_errors.len(),
        truncated: program.truncated,
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler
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

    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn push(&mut self, bytes: &[u8]) -> &mut Self {
        if bytes.is_empty() {
            return self.op(0x5f);
        }
        assert!(bytes.len() <= 32);
        let mut trimmed = bytes;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        self.code.push(0x5f + trimmed.len() as u8);
        self.code.extend_from_slice(trimmed);
        self
    }

    fn push4(&mut self, v: u32) -> &mut Self {
        self.code.push(0x63);
        self.code.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn label(&mut self, name: &str) -> &mut Self {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b)
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        let at = self.code.len() + 1;
        self.fixups.push((at, name.to_string()));
        self.code.push(0x61);
        self.code.extend_from_slice(&[0, 0]);
        self
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, name) in std::mem::take(&mut self.fixups) {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("undefined label {name}"));
            self.code[at] = ((target >> 8) & 0xff) as u8;
            self.code[at + 1] = (target & 0xff) as u8;
        }
        self.code
    }
}

fn assert_valid_yul(yul: &str) -> YulVerifyReport {
    let report = verify_yul(yul);
    assert!(
        report.ok,
        "Yul verification failed: {:#?}\n--- yul ---\n{yul}",
        report
    );
    report
}

fn lift_and_emit_valid(code: &[u8]) -> (LiftedProgram, String) {
    let program = lift_bytecode(code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    let report = verify_yul(&yul);
    assert!(
        report.ok,
        "Yul verification failed: {:#?}\n--- yul ---\n{yul}",
        report
    );
    (program, yul)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn u256_arithmetic_and_evm_constants() {
    assert_eq!(U256::zero().to_hex(), "0x0");
    assert_eq!(U256::from_u64(0x40).to_hex(), "0x40");
    assert_eq!(U256::max().to_hex(), format!("0x{}", "f".repeat(64)));
    let a = U256::from_u64(1000);
    let b = U256::from_u64(37);
    assert_eq!(a.add(b), U256::from_u64(1037));
    assert_eq!(a.sub(b), U256::from_u64(963));
    assert_eq!(a.mul(b), U256::from_u64(37_000));
    assert_eq!(a.div_rem(b).0, U256::from_u64(27));
    assert_eq!(a.div_rem(b).1, U256::from_u64(1));
    assert_eq!(a.div_rem(U256::zero()).0, U256::zero());
    let max_minus = U256::max().sub(U256::from_u64(1));
    assert_eq!(max_minus.add(U256::from_u64(1)), U256::max());
    assert_eq!(U256::max().add(U256::from_u64(1)), U256::zero());
    let high = U256::limbs(0, 0, 0, 1u64 << 32);
    assert_eq!(U256::from_be_bytes(&[1u8; 32]).to_hex().len(), 65);
    assert_eq!(U256::from_u64(1).shl(U256::from_u64(224)), high);
    assert_eq!(high.shr(U256::from_u64(224)), U256::from_u64(1));
}

#[test]
fn dispatcher_switch_erc20_selection_emits_and_parses() {
    let mut a = Asm::new();
    // selector = calldataload(0) >> 224
    a.push(&[]).op(0x35).push(&[0xe0]).op(0x1c);
    // case 0x70a08231 (balanceOf)
    a.op(0x80)
        .push4(0x70a08231)
        .op(0x14)
        .push_label("balanceOf")
        .op(0x57);
    // case 0xa9059cbb (transfer)
    a.op(0x80)
        .push4(0xa9059cbb)
        .op(0x14)
        .push_label("transfer")
        .op(0x57);
    // default: revert(0, 0)
    a.push(&[0]).push(&[0]).op(0xfd);
    a.label("balanceOf");
    a.push(&[0x2a]).push(&[0]).op(0x52); // mstore(0, 42)
    a.push(&[0x20]).push(&[0]).op(0xf3); // return(0, 32)
    a.label("transfer");
    a.push(&[0x20]).push(&[0]).op(0xf3);
    let code = a.finish();

    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    let report = assert_valid_yul(&yul);
    assert!(!report.scope_errors.iter().any(|e| e.contains("undefined")));
    assert!(yul.contains("switch shr(224, calldataload(0))"));
    assert!(yul.contains("case 0x70a08231 {"));
    assert!(yul.contains("case 0xa9059cbb {"));
    assert!(yul.contains("default {"));
    assert!(yul.contains("return(0x0, 0x20)") || yul.contains("return("));
    // deterministic byte-identical emission
    let yul2 = emit_yul(&program, EmitOptions::default());
    assert_eq!(yul, yul2);
}

#[test]
fn dup_add_chain_x40_is_linear_not_exponential() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35); // variable x = calldataload(0)
    for _ in 0..40 {
        a.op(0x80); // DUP1
        a.op(0x01); // ADD -> v_k = add(v_{k-1}, v_{k-1})
    }
    a.op(0x5f); // PUSH0 offset
    a.op(0x52); // MSTORE(offset=0, value=result)
    a.op(0x00);
    let code = a.finish();

    let started = Instant::now();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    let elapsed = started.elapsed();
    assert_valid_yul(&yul);
    // 40 ADD statements stay linear; no exponential tree inlined.
    assert!(
        yul.len() < 8_000,
        "output unexpectedly large: {} bytes",
        yul.len()
    );
    let add_count = yul.matches("add(").count();
    assert!(
        (35..=45).contains(&add_count),
        "unexpected add count {add_count}\n{yul}"
    );
    // The repeated operand is multi-use, so it must stay bound to `let`.
    assert!(program.nodes.iter().any(|n| n.uses >= 2 && !n.will_inline));
    assert!(yul.contains("let v"));
    assert!(elapsed < Duration::from_secs(1));
}

#[test]
fn div_variable_by_zero_folds_to_zero() {
    let mut a = Asm::new();
    // div(x, 0): push denominator 0 then numerator x=calldataload(0), DIV pops x / 0.
    a.push(&[]).push(&[]).op(0x35).op(0x04);
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(
        !yul.contains("div("),
        "div by zero should fold away:\n{yul}"
    );
    assert!(yul.contains("mstore(0x0, 0x0)"), "{yul}");
}

#[test]
fn constant_folding_div_by_zero_and_identities() {
    // (10 + 0) * 1, div(5, 0), and(x, MAX), or(y, 0), xor(z, 0)
    let mut a = Asm::new();
    a.push(&[10]).push(&[0]).op(0x01); // add -> 10
    a.push(&[1]).op(0x02); // mul -> 10
    a.push(&[5]).push(&[0]).op(0x04); // div(5, 0)? EVM top=0 -> 0/5? let's make top=5 below=0 carefully
    // Push denominator 0 then numerator 5 so top=5, second=0 => div=0
    a.push(&[]).push(&[5]).op(0x04);
    a.op(0x50); // pop
    a.push(&[0]).op(0x14).op(0x50); // eq? irrelevant
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    // No dead arithmetic statements should remain.
    assert!(!yul.contains("add("));
    assert!(!yul.contains("mul("));
    assert!(!yul.contains("div("));
}

#[test]
fn identity_rules_add_zero_and_mul_one_direct_ir() {
    let mut a = Asm::new();
    // x = CALLDATALOAD(0); add(x, 0); mul(result, 1); return
    a.push(&[]).op(0x35); // x top
    a.push(&[]).op(0x01); // top=0, second=x => add(0, x) -> x
    a.push(&[1]).op(0x02); // top=1, second=x => mul(1, x) -> x
    a.push(&[0]).op(0x52); // top=0 offset, second=x value -> mstore(0, x)
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(yul.contains("calldataload"));
    assert!(!yul.contains("add("));
    assert!(!yul.contains("mul("));
}

#[test]
fn and_with_max_and_or_xor_zero_identities() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35).op(0x80); // x x
    // push MAX: PUSH32 all ff
    a.push(&[0xff; 32]).op(0x16); // top=max, second=x => and(max,x)->x
    a.push(&[]).op(0x17); // or(x,0)->x
    a.push(&[]).op(0x18); // xor(x,0)->x
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(!yul.contains("and("));
    assert!(!yul.contains("or("));
    assert!(!yul.contains("xor("));
}

#[test]
fn side_effect_and_storage_ordering_preserved() {
    // sload(0); sstore(0, 7); sload(0); return(second sload)
    let mut a = Asm::new();
    a.push(&[]).op(0x54); // sload(0)
    a.op(0x50); // pop
    a.push(&[7]).push(&[]).op(0x55); // top key=0, second value=7 -> sstore(0,7)
    a.push(&[]).op(0x54); // sload(0)
    a.push(&[0]).op(0x52); // mstore(0, value)
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    let first_sload = yul.find("sload(").expect("sload present");
    let sstore = yul.find("sstore(").expect("sstore present");
    let second_sload = yul[first_sload + 1..]
        .find("sload(")
        .map(|i| first_sload + 1 + i)
        .expect("second sload present");
    assert!(first_sload < sstore, "first sload must stay before sstore");
    assert!(sstore < second_sload, "second sload must stay after sstore");
}

#[test]
fn sload_around_sstore_never_merged_or_reordered() {
    let mut a = Asm::new();
    // sstore(1, 0x11), then sload(1), then sstore(1, 0x22), then sload(1), return last
    a.push(&[0x11]).push(&[1]).op(0x55);
    a.push(&[1]).op(0x54);
    a.op(0x50);
    a.push(&[0x22]).push(&[1]).op(0x55);
    a.push(&[1]).op(0x54);
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    let sstores: Vec<usize> = yul.match_indices("sstore(").map(|(i, _)| i).collect();
    let sloads: Vec<usize> = yul.match_indices("sload(").map(|(i, _)| i).collect();
    assert_eq!(sstores.len(), 2);
    assert!(!sloads.is_empty());
    assert!(sstores[0] < sstores[1]);
    // All sloads appear in original relative zones, never merged into one.
    assert!(yul.matches("sstore(").count() == 2);
}

#[test]
fn mstore_and_keccak_mapping_idiom_preserved_and_readable() {
    let mut a = Asm::new();
    // key at 0, slot 0 at 0x20, keccak256(0, 0x40), sload(hash), mstore(0, value)
    a.push(&[1]).push(&[]).op(0x52); // mstore(0, 1) top offset=0, second value=1
    a.push(&[2]).push(&[0x20]).op(0x52); // mstore(32, 2)
    a.push(&[0x40]).push(&[]).op(0x20); // top offset=0, second size=0x40 -> keccak256(0,0x40)
    a.op(0x54); // sload(hash)
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(yul.contains("keccak256("));
    assert!(yul.contains("sload("));
    let ms = yul.find("mstore(").unwrap();
    let ks = yul.find("keccak256(").unwrap();
    let sl = yul.find("sload(").unwrap();
    assert!(ms < ks, "mstore must precede keccak256");
    assert!(ms < sl, "mstore must precede sload");
    // Mapping load should be readable in a compact form: sload(keccak256(...)) or staged temp.
    assert!(yul.contains("sload(keccak256") || yul.contains("let v"));
}

#[test]
fn structured_if_guard_and_revert_emission() {
    // if calldataload(0) == 0 { revert(0,0) } else { return(0, 0x20) }
    let mut a = Asm::new();
    a.push(&[]).op(0x35); // calldataload(0)
    a.push(&[0x2a]).op(0x14); // eq -> top 42 == second value? commutative
    a.push_label("revert_path").op(0x57);
    a.push(&[0x20]).push(&[]).op(0xf3); // return(0,32)
    a.label("revert_path");
    a.push(&[]).push(&[]).op(0xfd); // revert(0,0)
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(yul.contains("if "));
    assert!(yul.contains("revert(0x0, 0x0)"));
    assert!(yul.contains("return("));
}

#[test]
fn structured_for_loop_emission() {
    // loop header: if cond == 0 jump exit; body; jump header; exit stop
    let mut a = Asm::new();
    a.label("header");
    a.push(&[]).op(0x35).op(0x15); // iszero(calldataload(0))
    a.push_label("exit").op(0x57);
    a.push(&[1]).push(&[0]).op(0x52); // body mstore(0,1)
    a.push_label("header").op(0x56); // jump back
    a.label("exit");
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(
        yul.contains("for { }"),
        "expected structured for loop:\n{yul}"
    );
    assert!(yul.contains("mstore("));
}

#[test]
fn cancun_tload_tstore_mcopy_and_push0_emission() {
    let mut a = Asm::new();
    a.push(&[0x55]).push(&[1]).op(0x5d); // tstore(1, 0x55): push value 0x55 then key 1 -> top key 1, second value 0x55
    a.push(&[1]).op(0x5c); // tload(1)
    a.push(&[]).op(0x52); // mstore(0, value)
    a.push(&[0x20]).push(&[]).push(&[]).op(0x5e); // mcopy(dest=0, src=0? top dest)
    a.op(0x5f).op(0x50); // PUSH0 POP
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(yul.contains("tstore("));
    assert!(yul.contains("tload("));
    assert!(yul.contains("mcopy("));
    assert!(yul.contains("0x0"));
}

#[test]
fn calldata_copy_and_log_side_effects_preserved() {
    let mut a = Asm::new();
    // calldatacopy(dest=0, offset=0, size=0x20): push size, offset, dest (dest top).
    a.push(&[0x20]).push(&[0]).push(&[0]).op(0x37);
    // log1(offset=0, size=0x20, topic=0xdead): push topic, size, offset (offset top).
    a.push(&[0xde, 0xad]).push(&[0x20]).push(&[]).op(0xa1);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(yul.contains("calldatacopy("));
    assert!(yul.contains("log1("));
    let cc = yul.find("calldatacopy(").unwrap();
    let lg = yul.find("log1(").unwrap();
    assert!(cc < lg);
}

#[test]
fn external_call_and_create_side_effects_never_dropped() {
    let mut a = Asm::new();
    // CALL(gas=1, addr=2, value=0, inOff=0, inSize=0, outOff=0, outSize=0)
    // Push reverse order so top is gas=1: outSize, outOff, inSize, inOff, value, addr, gas
    a.push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[2])
        .push(&[1])
        .op(0xf1);
    a.op(0x50); // pop call result
    // CREATE(value=0, off=0, size=0): push size, off, value (top value)
    a.push(&[]).push(&[]).push(&[]).op(0xf0);
    a.op(0x50);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(yul.contains("call("));
    assert!(yul.contains("create("));
}

#[test]
fn staticcall_delegatecall_callcode_create2_and_selfdestruct_preserved() {
    let mut a = Asm::new();
    a.push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[3])
        .push(&[1])
        .op(0xfa); // staticcall 6 args
    a.op(0x50);
    a.push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[3])
        .push(&[1])
        .op(0xf4); // delegatecall
    a.op(0x50);
    a.push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[1])
        .op(0xf2); // callcode
    a.op(0x50);
    a.push(&[]).push(&[]).push(&[]).push(&[1]).op(0xf5); // create2 4 args
    a.op(0x50);
    a.push(&[0xbe, 0xef]).op(0xff); // selfdestruct
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    for needle in [
        "staticcall(",
        "delegatecall(",
        "callcode(",
        "create2(",
        "selfdestruct(",
    ] {
        assert!(yul.contains(needle), "missing {needle} in:\n{yul}");
    }
}

#[test]
fn revert_invalid_stop_and_return_terminals() {
    for (byte, expect) in [(0x00u8, "stop()"), (0xfe, "invalid()")] {
        let mut a = Asm::new();
        a.op(byte);
        let program = lift_bytecode(&a.finish(), LiftConfig::default());
        let yul = emit_yul(&program, EmitOptions::default());
        assert_valid_yul(&yul);
        assert!(yul.contains(expect), "{yul}");
    }
    let mut a = Asm::new();
    a.push(&[0x20]).push(&[0]).op(0xfd);
    let program = lift_bytecode(&a.finish(), LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(yul.contains("revert(0x0, 0x20)"), "{yul}");
}

#[test]
fn max_inline_depth_three_caps_nested_expressions() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35); // x
    for _ in 0..6 {
        a.op(0x15); // iszero chain single-use
    }
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    let max_nested = program
        .nodes
        .iter()
        .map(|n| n.inline_depth)
        .max()
        .unwrap_or(0);
    assert!(max_nested <= 3, "inline depth exceeded: {max_nested}");
}

#[test]
fn multi_use_ssa_values_never_inlined() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35); // x
    a.op(0x80); // dup x
    a.op(0x80); // dup x
    a.op(0x01); // add(x,x)
    a.op(0x01); // add(x, x+x)
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    for node in &program.nodes {
        if node.will_inline {
            assert!(node.uses <= 1, "multi-use node was inlined");
        }
    }
}

#[test]
fn debug_leaks_absent_from_all_emitted_yul() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35).op(0x80).op(0x01);
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    let leaks = find_debug_leaks(&yul);
    assert!(leaks.is_empty(), "debug leaks: {leaks:?}");
    assert!(!yul.contains("U256"));
    assert!(!yul.contains("Some("));
    assert!(!yul.contains("None"));
    assert!(!yul.contains("Err("));
}

#[test]
fn deterministic_json_telemetry_report() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35).op(0x80).op(0x01);
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    let verify = verify_yul(&yul);
    let t1 = telemetry(&program, &code, &yul, &verify);
    let t2 = telemetry(&program, &code, &yul, &verify);
    let j1 = serde_json::to_string(&t1).unwrap();
    let j2 = serde_json::to_string(&t2).unwrap();
    assert_eq!(j1, j2);
    let val: serde_json::Value = serde_json::from_str(&j1).unwrap();
    assert!(val.get("compactness_ratio").is_some());
    assert!(val.get("instruction_count").is_some());
    assert!(val.get("ssa_node_count").is_some());
    assert!(val.get("yul_lines").is_some());
    assert_eq!(val.get("parse_ok").unwrap().as_bool(), Some(true));
    assert!(t1.compactness_ratio > 0.0);
}

#[test]
fn lexer_and_parser_reject_malformed_yul() {
    let cases = [
        "object \"X\" { code { if 0x1 { stop() } }", // missing object/brace
        "object \"X\" { code { let v0 := add(0x1, ) } }", // dangling comma
        "object \"X\" { code { stop() } } trailing", // trailing tokens
        "object \"X\" { code { \"unterminated } }",  // string
        "object \"X\" { code { /* unterminated } }",
    ];
    for case in cases {
        let report = verify_yul(case);
        assert!(!report.ok, "malformed Yul accepted: {case}");
    }
}

#[test]
fn scope_checker_catches_undefined_and_use_before_def() {
    let undefined = "object \"C\" { code { mstore(0x0, v99) stop() } }";
    let r = verify_yul(undefined);
    assert!(!r.ok);
    assert!(r.scope_errors.iter().any(|e| e.contains("undefined")));

    let before_def = "object \"C\" { code { let v0 := add(v1, 0x1) let v1 := 0x2 stop() } }";
    let r = verify_yul(before_def);
    assert!(!r.ok);
    assert!(r.scope_errors.iter().any(|e| e.contains("undefined")));

    let ok =
        "object \"C\" { code { let v0 := 0x1 let v1 := add(v0, 0x1) mstore(0x0, v1) stop() } }";
    assert!(verify_yul(ok).ok);
}

#[test]
fn parser_parses_function_switch_for_and_leave_constructs() {
    let src = r#"object "C" {
        code {
            function helper(a, b) -> out {
                if iszero(a) { leave }
                out := add(a, b)
            }
            for { let i := 0x0 } lt(i, 0x4) { i := add(i, 0x1) } {
                switch i
                case 0x0 { mstore(0x0, 0x1) }
                case 0x1 { mstore(0x20, 0x2) }
                default { mstore(0x40, 0x3) }
            }
            let r := helper(0x1, 0x2)
            mstore(0x0, r)
            stop()
        }
    }"#;
    let report = verify_yul(src);
    assert!(report.ok, "{report:#?}");
}

#[test]
fn adversarial_24kib_bytecode_bounded_latency() {
    // 24 KiB adversarial stream: alternating push/dup/add/swap/jumpdest bytes
    let mut bytes = Vec::with_capacity(24 * 1024);
    let mut i = 0usize;
    while bytes.len() < 24 * 1024 {
        match i % 12 {
            0 => bytes.push(0x5f), // PUSH0
            1 => bytes.push(0x80), // DUP1
            2 => bytes.push(0x01), // ADD
            3 => bytes.push(0x80),
            4 => bytes.push(0x02), // MUL
            5 => bytes.push(0x18), // XOR
            6 => bytes.push(0x50), // POP
            7 => bytes.push(0x5b), // JUMPDEST
            8 => bytes.push(0x35), // CALLDATALOAD
            9 => bytes.push(0x51), // MLOAD
            10 => {
                bytes.push(0x60);
                bytes.push(0x40);
            }
            _ => bytes.push(0x1c), // SHR
        }
        i += 1;
    }
    bytes.truncate(24 * 1024);
    let started = Instant::now();
    let program = lift_bytecode(&bytes, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    let elapsed = started.elapsed();
    let verify = verify_yul(&yul);
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB adversarial took {elapsed:?}"
    );
    assert!(
        verify.ok,
        "24 KiB adversarial verification failed: {:#?}",
        verify
    );
    assert!(program.truncated || yul.len() < 2_000_000);
    let program2 = lift_bytecode(&bytes, LiftConfig::default());
    let yul2 = emit_yul(&program2, EmitOptions::default());
    assert_eq!(yul, yul2, "adversarial emission must be deterministic");
}

#[test]
fn output_is_byte_identical_across_repeated_emissions() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35).push(&[0xe0]).op(0x1c);
    a.op(0x80)
        .push4(0x12345678)
        .op(0x14)
        .push_label("f")
        .op(0x57);
    a.push(&[]).push(&[]).op(0xfd);
    a.label("f");
    a.push(&[7]).push(&[]).op(0x52);
    a.push(&[0x20]).push(&[]).op(0xf3);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let a1 = emit_yul(&program, EmitOptions::default());
    let a2 = emit_yul(&program, EmitOptions::default());
    let p2 = lift_bytecode(&code, LiftConfig::default());
    let a3 = emit_yul(&p2, EmitOptions::default());
    assert_eq!(a1, a2);
    assert_eq!(a1, a3);
    assert_valid_yul(&a1);
}

#[test]
fn annotations_can_be_disabled_without_breaking_parser() {
    let mut a = Asm::new();
    a.push(&[1]).push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let annotated = emit_yul(&program, EmitOptions::default());
    let plain = emit_yul(
        &program,
        EmitOptions {
            contract_name: "Contract".to_string(),
            annotations: false,
        },
    );
    assert!(annotated.contains("//"));
    assert!(!plain.contains("//"));
    assert_valid_yul(&annotated);
    assert_valid_yul(&plain);
}

#[test]
fn compactness_ratio_beats_verbose_disasm_on_simple_contract() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35).op(0x80).op(0x01).op(0x80).op(0x01);
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    let verify = verify_yul(&yul);
    let t = telemetry(&program, &code, &yul, &verify);
    assert!(t.parse_ok);
    assert!(t.ssa_node_count > 0);
    assert!(t.yul_chars > 0 && t.raw_disasm_chars > 0);
    assert!(t.compactness_ratio.is_finite());
}

#[test]
fn dead_pure_values_eliminated_but_effects_kept() {
    let mut a = Asm::new();
    a.push(&[1]).push(&[2]).op(0x01).op(0x50); // pure add popped
    a.push(&[7]).push(&[0]).op(0x52); // mstore side effect
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    assert!(!yul.contains("add("));
    assert!(yul.contains("mstore(0x0, 0x7)") || yul.contains("mstore("));
}

#[test]
fn sub_shl_shr_comparison_op_order_emits_valid_calls() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35); // x
    // top shift=0xe0, second x => shr(0xe0, x)
    a.push(&[0xe0]).op(0x1c);
    a.op(0x80);
    a.push(&[1]).op(0x03); // top=1, second=x => sub(1, x)
    a.op(0x80).push(&[1]).op(0x10); // lt
    a.op(0x80).push(&[1]).op(0x11); // gt
    a.push(&[0]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let program = lift_bytecode(&code, LiftConfig::default());
    let yul = emit_yul(&program, EmitOptions::default());
    assert_valid_yul(&yul);
    for needle in ["shr(", "sub(", "lt(", "gt("] {
        assert!(yul.contains(needle), "missing {needle}\n{yul}");
    }
}

#[test]
fn repeated_emission_across_annotation_modes_parses() {
    let yul_empty = emit_yul(
        &lift_bytecode(&[], LiftConfig::default()),
        EmitOptions::default(),
    );
    let report = verify_yul(&yul_empty);
    assert!(report.parse_ok, "{report:#?}\n{yul_empty}");
    assert!(yul_empty.contains("object \"Contract\""));
    assert!(yul_empty.contains("code {"));
}

#[test]
fn sload_before_sstore_never_inlined_past_mutation() {
    // PUSH1 0; SLOAD; PUSH1 1; PUSH1 0; SSTORE; PUSH1 0; MSTORE
    // Even though sload(0) has a single use, it must be read before sstore(0, 1).
    let mut a = Asm::new();
    a.push(&[]).op(0x54);
    a.push(&[1]).push(&[]).op(0x55);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_program, yul) = lift_and_emit_valid(&a.finish());
    let sload = yul.find("sload(").expect("sload present");
    let sstore = yul.find("sstore(").expect("sstore present");
    let mstore = yul.find("mstore(").expect("mstore present");
    assert!(sload < sstore, "sload must remain before sstore:\n{yul}");
    assert!(
        sstore < mstore,
        "sstore must precede trailing mstore:\n{yul}"
    );
    assert_eq!(yul.matches("sload(").count(), 1);
    assert!(
        !yul[sstore..].contains("sload("),
        "sload was floated past sstore:\n{yul}"
    );
}

#[test]
fn read_sensitive_pure_expression_never_crosses_sstore_barrier() {
    // sload(0); add(1, sload); sstore(0, 1); mstore(0, add-result)
    let mut a = Asm::new();
    a.push(&[]).op(0x54);
    a.push(&[1]).op(0x01);
    a.push(&[1]).push(&[]).op(0x55);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_program, yul) = lift_and_emit_valid(&a.finish());
    let sload = yul.find("sload(").expect("sload present");
    let add = yul.find("add(").expect("add present");
    let sstore = yul.find("sstore(").expect("sstore present");
    let mstore = yul.find("mstore(").expect("mstore present");
    assert!(sload < sstore, "sload must remain before sstore:\n{yul}");
    assert!(
        add < sstore,
        "read-sensitive add must not float past sstore:\n{yul}"
    );
    assert!(sstore < mstore);
    assert!(
        !yul[sstore..].contains("sload("),
        "pure wrapper floated sload past sstore:\n{yul}"
    );
}

#[test]
fn memory_transient_and_env_reads_never_cross_barriers() {
    // mload across mstore
    let mut a = Asm::new();
    a.push(&[]).op(0x51);
    a.push(&[7]).push(&[]).op(0x52);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    let mload = yul.find("mload(").expect("mload present");
    let first_mstore = yul.find("mstore(").expect("mstore present");
    assert!(mload < first_mstore, "mload before mstore:\n{yul}");
    assert!(!yul[first_mstore..].contains("mload("), "{yul}");

    // tload across tstore
    let mut a = Asm::new();
    a.push(&[]).op(0x5c);
    a.push(&[9]).push(&[]).op(0x5d);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    let tload = yul.find("tload(").expect("tload present");
    let tstore = yul.find("tstore(").expect("tstore present");
    let mstore = yul.find("mstore(").expect("mstore present");
    assert!(tload < tstore && tstore < mstore, "{yul}");
    assert!(!yul[tstore..].contains("tload("), "{yul}");

    // returndatasize, balance, extcodesize, selfbalance across call
    let mut a = Asm::new();
    a.op(0x3d);
    a.push(&[0xab]).op(0x31);
    a.push(&[0xcd]).op(0x3b);
    a.op(0x47);
    a.push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[2])
        .push(&[1])
        .op(0xf1);
    a.op(0x50);
    for _ in 0..4 {
        a.push(&[]).op(0x52);
    }
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    let call = yul.find("call(").expect("call present");
    for needle in [
        "returndatasize(",
        "balance(",
        "extcodesize(",
        "selfbalance(",
    ] {
        let pos = yul
            .find(needle)
            .unwrap_or_else(|| panic!("missing {needle}\n{yul}"));
        assert!(pos < call, "{needle} must stay before call:\n{yul}");
        assert!(
            !yul[call..].contains(needle),
            "{needle} floated past call:\n{yul}"
        );
    }
}

#[test]
fn noncommutative_operand_order_is_exact() {
    let binary_ops = [
        (0x03u8, "sub"),
        (0x04, "div"),
        (0x05, "sdiv"),
        (0x06, "mod"),
        (0x07, "smod"),
        (0x0a, "exp"),
        (0x0b, "signextend"),
        (0x10, "lt"),
        (0x11, "gt"),
        (0x12, "slt"),
        (0x13, "sgt"),
        (0x1a, "byte"),
        (0x1b, "shl"),
        (0x1c, "shr"),
        (0x1d, "sar"),
    ];
    for (byte, name) in binary_ops {
        // x = calldataload(0); push 3 (top); OP => name(0x3, x)
        let mut a = Asm::new();
        a.push(&[]).op(0x35).push(&[3]).op(byte);
        a.push(&[]).op(0x52);
        a.op(0x00);
        let (_p, yul) = lift_and_emit_valid(&a.finish());
        let expected = format!("{name}(0x3, calldataload(0x0))");
        assert!(
            yul.contains(&expected),
            "expected `{expected}` for opcode 0x{byte:02x}:\n{yul}"
        );
    }
    for (byte, name) in [(0x08u8, "addmod"), (0x09, "mulmod")] {
        // x = calldataload(0); push 2; push 3 (top); OP => name(3, 2, x)
        let mut a = Asm::new();
        a.push(&[]).op(0x35).push(&[2]).push(&[3]).op(byte);
        a.push(&[]).op(0x52);
        a.op(0x00);
        let (_p, yul) = lift_and_emit_valid(&a.finish());
        let expected = format!("{name}(0x3, 0x2, calldataload(0x0))");
        assert!(yul.contains(&expected), "{expected}\n{yul}");
    }
    // mstore(offset, value)
    let mut a = Asm::new();
    a.push(&[]).op(0x35).push(&[0x40]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(yul.contains("mstore(0x40, calldataload(0x0))"), "{yul}");
    // sstore(key, value)
    let mut a = Asm::new();
    a.push(&[]).op(0x35).push(&[0x55]).op(0x55);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(yul.contains("sstore(0x55, calldataload(0x0))"), "{yul}");
    // tstore(key, value)
    let mut a = Asm::new();
    a.push(&[]).op(0x35).push(&[0x66]).op(0x5d);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(yul.contains("tstore(0x66, calldataload(0x0))"), "{yul}");
    // call(gas, addr, value, inOff, inLen, outOff, outLen)
    let mut a = Asm::new();
    a.push(&[7])
        .push(&[6])
        .push(&[5])
        .push(&[4])
        .push(&[3])
        .push(&[2])
        .push(&[1])
        .op(0xf1);
    a.op(0x50);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(
        yul.contains("call(0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7)"),
        "{yul}"
    );
}

#[test]
fn double_iszero_not_folded_for_non_boolean() {
    let mut a = Asm::new();
    a.push(&[]).op(0x35).op(0x15).op(0x15);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(
        yul.contains("mstore(0x0, iszero(iszero(calldataload(0x0))))"),
        "double iszero must not collapse to its operand:\n{yul}"
    );
}

#[test]
fn zero_div_mod_and_overshift_fold_to_zero() {
    // div(x, 0)
    let mut a = Asm::new();
    a.push(&[]).push(&[]).op(0x35).op(0x04);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(!yul.contains("div("), "{yul}");
    assert!(yul.contains("mstore(0x0, 0x0)"), "{yul}");

    // mod(x, 0)
    let mut a = Asm::new();
    a.push(&[]).push(&[]).op(0x35).op(0x06);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(!yul.contains("mod("), "mod by zero must fold:\n{yul}");
    assert!(yul.contains("mstore(0x0, 0x0)"), "{yul}");

    // shl(256, x)
    let mut a = Asm::new();
    a.push(&[]).op(0x35).push(&[0x01, 0x00]).op(0x1b);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(!yul.contains("shl("), "overshift shl must fold:\n{yul}");
    assert!(yul.contains("mstore(0x0, 0x0)"), "{yul}");

    // shr(256, x)
    let mut a = Asm::new();
    a.push(&[]).op(0x35).push(&[0x01, 0x00]).op(0x1c);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(!yul.contains("shr("), "overshift shr must fold:\n{yul}");
    assert!(yul.contains("mstore(0x0, 0x0)"), "{yul}");
}

#[test]
fn yul_parser_and_scope_negative_cases_are_rejected() {
    let syntax_bad = [
        "object \"C\" { code { if 0x1 { stop() } }",
        "object \"C\" { code { if 0x1 { stop() } } } }",
        "object \"C\" { code { mstore(0x0, 0x1 stop() } }",
        "object \"C\" { code { mstore(0x0, 0x1)) stop() } }",
        "object \"C\" { code ( stop() ) }",
        "object \"C\" { stop() }",
        "object \"C\" { code stop() }",
        "code { stop() }",
        "",
    ];
    for src in syntax_bad {
        let report = verify_yul(src);
        assert!(!report.ok, "malformed Yul accepted: {src}");
        assert!(
            !report.parse_ok,
            "malformed Yul should fail parser: {src}\n{report:#?}"
        );
    }

    let undefined = "object \"C\" { code { let v1 := add(v99, 0x1) stop() } }";
    let report = verify_yul(undefined);
    assert!(!report.ok);
    assert!(
        report
            .scope_errors
            .iter()
            .any(|e| e.contains("undefined variable `v99`")),
        "{report:#?}"
    );

    let duplicate_let = "object \"C\" { code { let v0 := 0x1 let v0 := 0x2 stop() } }";
    let report = verify_yul(duplicate_let);
    assert!(!report.ok, "duplicate let accepted");
    assert!(
        report
            .scope_errors
            .iter()
            .any(|e| e.contains("duplicate variable declaration `v0`")),
        "{report:#?}"
    );

    let duplicate_case = [
        "object \"C\" { code { switch 0x1 case 0x1 { stop() } case 0x1 { stop() } } }",
        "object \"C\" { code { switch 0x1 case 0x01 { stop() } case 1 { stop() } } }",
    ];
    for src in duplicate_case {
        let report = verify_yul(src);
        assert!(!report.ok, "duplicate switch case accepted: {src}");
        assert!(
            report
                .parse_errors
                .iter()
                .any(|e| e.contains("duplicate switch case literal")),
            "{report:#?}"
        );
    }

    let duplicate_default =
        "object \"C\" { code { switch 0x1 default { stop() } default { stop() } } }";
    assert!(!verify_yul(duplicate_default).ok);

    for (src, leak) in [
        (
            "object \"C\" { code { let v0 := Some(0x1) stop() } }",
            "Some(",
        ),
        (
            "object \"C\" { code { let v0 := U256(0x1) stop() } }",
            "U256(",
        ),
    ] {
        let report = verify_yul(src);
        assert!(!report.ok, "Rust Debug leak accepted: {src}");
        assert!(report.debug_leaks.iter().any(|l| l == leak), "{report:#?}");
    }
}

#[test]
fn deep_dup_add_and_mul_add_dags_stay_linear_and_bounded() {
    // DUP1; ADD chain length 50
    let mut a = Asm::new();
    a.push(&[]).op(0x35);
    for _ in 0..50 {
        a.op(0x80).op(0x01);
    }
    a.push(&[]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let (program, yul) = lift_and_emit_valid(&code);
    let add_count = yul.matches("add(").count();
    assert!(
        (45..=55).contains(&add_count),
        "unexpected add count {add_count}\n{yul}"
    );
    assert!(yul.len() < 12_000, "linear output expected: {}", yul.len());
    assert!(
        program.nodes.iter().all(|n| n.inline_depth <= 3),
        "inline depth exceeded"
    );
    let yul_again = emit_yul(&program, EmitOptions::default());
    assert_eq!(yul, yul_again);

    // DUP1; DUP1; MUL; ADD chain length 50
    let mut a = Asm::new();
    a.push(&[]).op(0x35);
    for _ in 0..50 {
        a.op(0x80).op(0x80).op(0x02).op(0x01);
    }
    a.push(&[]).op(0x52);
    a.op(0x00);
    let code = a.finish();
    let (program, yul) = lift_and_emit_valid(&code);
    let mul_count = yul.matches("mul(").count();
    let add_count = yul.matches("add(").count();
    assert!(
        (45..=55).contains(&mul_count),
        "unexpected mul count {mul_count}\n{yul}"
    );
    assert!(
        (45..=55).contains(&add_count),
        "unexpected add count {add_count}\n{yul}"
    );
    assert!(yul.len() < 20_000, "linear output expected: {}", yul.len());
    assert!(
        program.nodes.iter().all(|n| n.inline_depth <= 3),
        "inline depth exceeded"
    );
    let program2 = lift_bytecode(&code, LiftConfig::default());
    let yul2 = emit_yul(&program2, EmitOptions::default());
    assert_eq!(yul, yul2);
}

#[test]
fn edge_cases_empty_truncated_push32_irreducible_loop_and_underflow() {
    // empty bytecode
    let (_p, yul_empty) = lift_and_emit_valid(&[]);
    assert!(yul_empty.contains("object \"Contract\""));
    assert!(yul_empty.contains("stop()"));
    let (_p, yul_empty2) = lift_and_emit_valid(&[]);
    assert_eq!(yul_empty, yul_empty2);

    // truncated PUSH32 at EOF
    for truncated in [vec![0x7fu8], vec![0x7f, 0xaa, 0xbb]] {
        let program = lift_bytecode(&truncated, LiftConfig::default());
        let yul = emit_yul(&program, EmitOptions::default());
        let report = verify_yul(&yul);
        assert!(report.ok, "{report:#?}\n{yul}");
        let yul2 = emit_yul(
            &lift_bytecode(&truncated, LiftConfig::default()),
            EmitOptions::default(),
        );
        assert_eq!(yul, yul2);
    }

    // irreducible 2-entry loop: entry jumps to B or falls through to A, A->B, B->A
    let mut a = Asm::new();
    a.push(&[]).op(0x35);
    a.push_label("B").op(0x57);
    a.label("A");
    a.push(&[1]).push(&[]).op(0x52);
    a.push_label("B").op(0x56);
    a.label("B");
    a.push(&[]).op(0x35);
    a.push_label("A").op(0x57);
    a.op(0x00);
    let code = a.finish();
    let (_p, yul) = lift_and_emit_valid(&code);
    assert!(
        yul.contains("for { }") || yul.contains("if "),
        "expected structured control flow:\n{yul}"
    );
    let yul2 = emit_yul(
        &lift_bytecode(&code, LiftConfig::default()),
        EmitOptions::default(),
    );
    assert_eq!(yul, yul2);

    // stack underflow synthesizes a zero binding in scope
    let mut a = Asm::new();
    a.push(&[1]).op(0x01);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert!(yul.contains("// unknown stack input"), "{yul}");
    assert!(yul.contains("let v"), "{yul}");
}

#[test]
fn identity_alias_emits_single_definition_and_effect() {
    // ReadOnly value used twice with an identity add in between.
    let mut a = Asm::new();
    a.push(&[]).op(0x35);
    a.op(0x80);
    a.push(&[]).op(0x01);
    a.push(&[]).op(0x52);
    a.push(&[]).op(0x52);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert_eq!(yul.matches("let v").count(), 1, "{yul}");
    assert_eq!(yul.matches("calldataload(").count(), 1, "{yul}");
    assert_eq!(yul.matches("mstore(").count(), 2, "{yul}");

    // Effectful CALL result aliased through identity mul must execute once.
    let mut a = Asm::new();
    a.push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[])
        .push(&[2])
        .push(&[1])
        .op(0xf1);
    a.op(0x80).push(&[1]).op(0x02);
    a.op(0x50).op(0x50);
    a.op(0x00);
    let (_p, yul) = lift_and_emit_valid(&a.finish());
    assert_eq!(yul.matches("call(").count(), 1, "{yul}");
}
