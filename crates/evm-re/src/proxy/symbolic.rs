//! Lightweight per-block symbolic stack analysis for proxy-specific patterns.
//!
//! This intentionally tracks only the pieces needed for proxy classification:
//! - `DELEGATECALL` target expressions of the form `Mask160(SLOAD(slot))` and
//!   packed-slot address extractions (`SHR`/`SHL`, `AND` masks, `DIV` powers of two)
//! - selector-extraction (`CALLDATALOAD(0) >> 224`) and selector-table lookups
//!   feeding a `DELEGATECALL` (EIP-2535 diamond fallback)
//! - static slot constants referenced by `PUSH` or `SLOAD`
//!
//! Expressions live in a per-block arena and are referenced by copyable ids. Stack
//! values are never deep-cloned, and all dependency metadata is precomputed when a
//! node is created, so adversarial `DUP`/binary-op sequences stay linear in input
//! size with no recursive traversal or drop.

use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet};

/// Diamond Loupe selectors (`facets()`, `facetAddresses()`, `facetAddress(bytes4)`,
/// `facetFunctionSelectors(address)`).
const DIAMOND_LOUPE_SELECTORS: [[u8; 4]; 4] = [
    [0x7a, 0x0e, 0xd6, 0x27],
    [0x52, 0xef, 0x6b, 0x2c],
    [0xcd, 0xff, 0xac, 0xc6],
    [0xad, 0xfc, 0xa1, 0x5e],
];

/// Hard cap on expression nodes allocated per basic block.
const MAX_NODES_PER_BLOCK: usize = 131_072;
/// Hard cap on tracked memory words per block.
const MAX_MEM_ENTRIES: usize = 4096;
/// Hard cap on memory words folded into a single `KECCAK256` preimage expression.
const MAX_MEM_SLICE_ENTRIES: usize = 64;

type NodeId = usize;
/// Node id 0 is always `Unknown`.
const UNKNOWN: NodeId = 0;

#[derive(Debug, Clone, Copy)]
enum Kind {
    Const([u8; 32]),
    CallDataLoad(NodeId),
    SLoad(NodeId),
    MLoad(NodeId),
    Mask160(NodeId),
    Selector,
    /// `keccak256(offset, size)` plus a snapshot of known memory words in that range.
    Keccak(NodeId, NodeId, NodeId),
    Bin(&'static str, NodeId, NodeId),
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct Node {
    kind: Kind,
    /// Expression is derived from the 4-byte calldata selector.
    selector_source: bool,
    /// Expression depends on the 4-byte calldata selector (including `CALLDATALOAD(0)`).
    depends_selector: bool,
    contains_sload: bool,
    contains_mload: bool,
    /// If this expression is derived from `SLOAD(slot)` through address-extraction
    /// operations, identifies the slot expression node.
    storage_slot: Option<NodeId>,
    /// If derived from `MLOAD(offset)` through masking/shifting, identifies the offset.
    memory_offset: Option<NodeId>,
}

struct Arena {
    nodes: Vec<Node>,
    max_nodes: usize,
}

impl Arena {
    fn new(max_nodes: usize) -> Self {
        let unknown = Node {
            kind: Kind::Unknown,
            selector_source: false,
            depends_selector: false,
            contains_sload: false,
            contains_mload: false,
            storage_slot: None,
            memory_offset: None,
        };
        Self {
            nodes: vec![unknown],
            max_nodes: max_nodes.max(2),
        }
    }

    fn node(&self, id: NodeId) -> Node {
        self.nodes.get(id).copied().unwrap_or(self.nodes[0])
    }

    fn add(&mut self, kind: Kind) -> NodeId {
        if self.nodes.len() >= self.max_nodes {
            return UNKNOWN;
        }

        let mut node = Node {
            kind,
            selector_source: false,
            depends_selector: false,
            contains_sload: false,
            contains_mload: false,
            storage_slot: None,
            memory_offset: None,
        };

        match kind {
            Kind::Const(_) | Kind::Unknown => {}
            Kind::Selector => {
                node.selector_source = true;
                node.depends_selector = true;
            }
            Kind::CallDataLoad(off) => {
                let off_node = self.node(off);
                node.selector_source = self.const_u64(off) == Some(0);
                node.depends_selector = node.selector_source || off_node.depends_selector;
            }
            Kind::SLoad(slot) => {
                let slot_node = self.node(slot);
                node.depends_selector = slot_node.depends_selector;
                node.contains_sload = true;
                node.storage_slot = Some(slot);
            }
            Kind::MLoad(off) => {
                let off_node = self.node(off);
                node.depends_selector = off_node.depends_selector;
                node.contains_mload = true;
                node.memory_offset = Some(off);
            }
            Kind::Mask160(inner) => {
                let inner_node = self.node(inner);
                node.selector_source = inner_node.selector_source;
                node.depends_selector = inner_node.depends_selector;
                node.contains_sload = inner_node.contains_sload;
                node.contains_mload = inner_node.contains_mload;
                node.storage_slot = inner_node.storage_slot;
                node.memory_offset = inner_node.memory_offset;
            }
            Kind::Keccak(off, size, data) => {
                let off_node = self.node(off);
                let size_node = self.node(size);
                let data_node = self.node(data);
                node.selector_source = off_node.selector_source
                    || size_node.selector_source
                    || data_node.selector_source;
                node.depends_selector = off_node.depends_selector
                    || size_node.depends_selector
                    || data_node.depends_selector;
                node.contains_sload =
                    off_node.contains_sload || size_node.contains_sload || data_node.contains_sload;
                node.contains_mload =
                    off_node.contains_mload || size_node.contains_mload || data_node.contains_mload;
            }
            Kind::Bin(op, lhs, rhs) => {
                let lhs_node = self.node(lhs);
                let rhs_node = self.node(rhs);
                node.selector_source = lhs_node.selector_source || rhs_node.selector_source;
                node.depends_selector = lhs_node.depends_selector || rhs_node.depends_selector;
                node.contains_sload = lhs_node.contains_sload || rhs_node.contains_sload;
                node.contains_mload = lhs_node.contains_mload || rhs_node.contains_mload;

                let lhs_const = matches!(lhs_node.kind, Kind::Const(_));
                let rhs_const = matches!(rhs_node.kind, Kind::Const(_));
                match op {
                    // Address extraction / cleaning from a storage slot or memory word.
                    "AND" => {
                        if lhs_const {
                            node.storage_slot = rhs_node.storage_slot;
                            node.memory_offset = rhs_node.memory_offset;
                        } else if rhs_const {
                            node.storage_slot = lhs_node.storage_slot;
                            node.memory_offset = lhs_node.memory_offset;
                        }
                    }
                    "SHR" | "SHL" | "SAR" | "DIV" if rhs_const => {
                        node.storage_slot = lhs_node.storage_slot;
                        node.memory_offset = lhs_node.memory_offset;
                    }
                    _ => {}
                }
            }
        }

        let id = self.nodes.len();
        self.nodes.push(node);
        id
    }

    fn const_word(&self, id: NodeId) -> Option<[u8; 32]> {
        match self.node(id).kind {
            Kind::Const(w) => Some(w),
            _ => None,
        }
    }

    fn const_u64(&self, id: NodeId) -> Option<u64> {
        let w = self.const_word(id)?;
        if w[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&w[24..32]);
        Some(u64::from_be_bytes(buf))
    }
}

/// Proxy-relevant evidence collected in a single pass over decoded instructions.
#[derive(Debug, Default)]
pub(crate) struct Evidence {
    pub has_delegatecall: bool,
    pub has_forwarding_pattern: bool,
    pub has_diamond_facets_selector: bool,
    pub has_diamond_selector_table: bool,
    /// Lowercase 64-char hex words pushed as constants anywhere in the bytecode.
    pub literal_words: BTreeSet<String>,
    /// Lowercase 64-char hex storage slots loaded by `SLOAD(constant)` (or derived
    /// from a symbolic `Mask160(SLOAD(constant))` delegatecall target).
    pub sload_slots: BTreeSet<String>,
    /// True if any `DELEGATECALL` target is backed by `SLOAD` (optionally masked).
    pub storage_backed_delegatecall: bool,
}

impl Evidence {
    pub(crate) fn has_slot(&self, slot_hex: &str) -> bool {
        self.literal_words.contains(slot_hex) || self.sload_slots.contains(slot_hex)
    }

    pub(crate) fn analyze(insns: &[Instruction]) -> Self {
        let mut ev = Self::default();

        for (idx, insn) in insns.iter().enumerate() {
            let b = insn.opcode.byte;
            if b == 0xf4 {
                ev.has_delegatecall = true;
                // Classic forwarding loop: CALLDATACOPY before DELEGATECALL and
                // RETURNDATACOPY after it.
                let before = &insns[idx.saturating_sub(24)..idx];
                let after = &insns[(idx + 1)..(idx + 24).min(insns.len())];
                if before.iter().any(|i| i.opcode.byte == 0x37)
                    && after.iter().any(|i| i.opcode.byte == 0x3e)
                {
                    ev.has_forwarding_pattern = true;
                }
            }
            if let Some(selector) = insn_selector4(insn)
                && DIAMOND_LOUPE_SELECTORS.contains(&selector)
            {
                ev.has_diamond_facets_selector = true;
            }
            if insn.opcode.is_push()
                && let Some(word) = insn.imm_as_word32()
            {
                ev.literal_words.insert(hex::encode(word));
            }
        }

        let cfg = ControlFlowGraph::build(insns);
        for block in cfg.blocks.values() {
            let block_insns = &insns[block.insn_start..block.insn_end];
            ev.analyze_block(block_insns);
        }

        ev
    }

    fn analyze_block(&mut self, insns: &[Instruction]) {
        if insns.is_empty() {
            return;
        }
        let max_nodes = insns
            .len()
            .saturating_mul(8)
            .saturating_add(64)
            .min(MAX_NODES_PER_BLOCK);
        let mut arena = Arena::new(max_nodes);
        let mut stack: Vec<NodeId> = Vec::with_capacity(32);
        let mut mem: BTreeMap<u64, NodeId> = BTreeMap::new();

        for insn in insns {
            let b = insn.opcode.byte;
            match b {
                // PUSH0..PUSH32
                0x5f => stack.push(arena.add(Kind::Const([0u8; 32]))),
                0x60..=0x7f => {
                    let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                    stack.push(arena.add(Kind::Const(word)));
                }
                // DUP1..DUP16
                0x80..=0x8f => {
                    let depth = (b - 0x80) as usize;
                    let v = if stack.len() > depth {
                        stack[stack.len() - 1 - depth]
                    } else {
                        UNKNOWN
                    };
                    stack.push(v);
                }
                // SWAP1..SWAP16
                0x90..=0x9f => {
                    let depth = (b - 0x90) as usize + 1;
                    let len = stack.len();
                    if len > depth {
                        stack.swap(len - 1, len - 1 - depth);
                    }
                }
                0x50 => {
                    let _ = pop(&mut stack);
                }
                0x35 => {
                    let off = pop(&mut stack);
                    stack.push(arena.add(Kind::CallDataLoad(off)));
                }
                0x51 => {
                    let off = pop(&mut stack);
                    let loaded = arena.const_u64(off).and_then(|o| mem.get(&o).copied());
                    let value = match loaded {
                        Some(v) => v,
                        None => arena.add(Kind::MLoad(off)),
                    };
                    stack.push(value);
                }
                0x52 => {
                    // MSTORE(offset, value)
                    let off = pop(&mut stack);
                    let val = pop(&mut stack);
                    if let Some(o) = arena.const_u64(off)
                        && (mem.contains_key(&o) || mem.len() < MAX_MEM_ENTRIES)
                    {
                        mem.insert(o, val);
                    }
                }
                0x54 => {
                    let slot = pop(&mut stack);
                    if let Some(word) = arena.const_word(slot) {
                        self.sload_slots.insert(hex::encode(word));
                    }
                    stack.push(arena.add(Kind::SLoad(slot)));
                }
                0x55 => {
                    // SSTORE(slot, value)
                    let _slot = pop(&mut stack);
                    let _val = pop(&mut stack);
                }
                0x20 => {
                    // KECCAK256(offset, size)
                    let off = pop(&mut stack);
                    let size = pop(&mut stack);
                    let data = memory_slice_expr(&mut arena, &mem, off, size);
                    stack.push(arena.add(Kind::Keccak(off, size, data)));
                }
                // AND
                0x16 => {
                    let a = pop(&mut stack);
                    let c = pop(&mut stack);
                    let ca = arena.const_word(a);
                    let cc = arena.const_word(c);
                    let pushed = if let (Some(wa), Some(wc)) = (ca, cc) {
                        arena.add(Kind::Const(and_words(&wa, &wc)))
                    } else if let Some(wa) = ca
                        && is_mask160(&wa)
                    {
                        arena.add(Kind::Mask160(c))
                    } else if let Some(wc) = cc
                        && is_mask160(&wc)
                    {
                        arena.add(Kind::Mask160(a))
                    } else {
                        arena.add(Kind::Bin("AND", a, c))
                    };
                    stack.push(pushed);
                }
                // SHR(shift, value) -> value >> shift
                0x1c => {
                    let shift = pop(&mut stack);
                    let value = pop(&mut stack);
                    if arena.const_u64(shift) == Some(224) && arena.node(value).selector_source {
                        stack.push(arena.add(Kind::Selector));
                    } else {
                        stack.push(arena.add(Kind::Bin("SHR", value, shift)));
                    }
                }
                // DIV(dividend, divisor) -> dividend / divisor
                0x04 => {
                    let divisor = pop(&mut stack);
                    let dividend = pop(&mut stack);
                    let is_selector = (arena.const_word(divisor).is_some_and(|w| is_pow2_224(&w))
                        && arena.node(dividend).selector_source)
                        || (arena.const_word(dividend).is_some_and(|w| is_pow2_224(&w))
                            && arena.node(divisor).selector_source);
                    if is_selector {
                        stack.push(arena.add(Kind::Selector));
                    } else {
                        stack.push(arena.add(Kind::Bin("DIV", dividend, divisor)));
                    }
                }
                // DELEGATECALL(gas, addr, argsOffset, argsSize, retOffset, retSize)
                0xf4 => {
                    if stack.len() >= 2 {
                        let target = stack[stack.len() - 2];
                        self.record_delegatecall_target(&arena, target);
                    }
                    for _ in 0..6 {
                        let _ = pop(&mut stack);
                    }
                    stack.push(UNKNOWN);
                }
                // Unary ops (ISZERO, NOT, CLZ)
                0x15 | 0x19 | 0x1e => {
                    let a = pop(&mut stack);
                    stack.push(arena.add(Kind::Bin(insn.opcode.name, a, UNKNOWN)));
                }
                // Ternary modular ops (ADDMOD, MULMOD)
                0x08 | 0x09 => {
                    for _ in 0..3 {
                        let _ = pop(&mut stack);
                    }
                    stack.push(UNKNOWN);
                }
                // Binary ops. EVM order: top of stack is the right-hand operand.
                0x01 | 0x02 | 0x03 | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x10 | 0x11 | 0x12
                | 0x13 | 0x14 | 0x17 | 0x18 | 0x1a | 0x1b | 0x1d => {
                    let top = pop(&mut stack);
                    let below = pop(&mut stack);
                    stack.push(arena.add(Kind::Bin(insn.opcode.name, below, top)));
                }
                _ => {
                    let inputs = insn.opcode.inputs as usize;
                    let outputs = insn.opcode.outputs as usize;
                    for _ in 0..inputs {
                        let _ = pop(&mut stack);
                    }
                    let len = stack.len();
                    stack.resize(len + outputs, UNKNOWN);
                }
            }
        }
    }

    fn record_delegatecall_target(&mut self, arena: &Arena, target: NodeId) {
        let target_node = arena.node(target);
        if let Some(slot) = target_node.storage_slot {
            self.storage_backed_delegatecall = true;
            if let Some(word) = arena.const_word(slot) {
                self.sload_slots.insert(hex::encode(word));
            }
            if arena.node(slot).depends_selector {
                self.has_diamond_selector_table = true;
            }
        }
        if let Some(offset) = target_node.memory_offset
            && arena.node(offset).depends_selector
        {
            self.has_diamond_selector_table = true;
        }
        if target_node.depends_selector
            && (target_node.contains_sload || target_node.contains_mload)
        {
            self.has_diamond_selector_table = true;
        }
    }
}

fn pop(stack: &mut Vec<NodeId>) -> NodeId {
    stack.pop().unwrap_or(UNKNOWN)
}

fn is_mask160(word: &[u8; 32]) -> bool {
    word[..12].iter().all(|&b| b == 0) && word[12..].iter().all(|&b| b == 0xff)
}

fn is_pow2_224(word: &[u8; 32]) -> bool {
    word[..3].iter().all(|&b| b == 0) && word[3] == 1 && word[4..].iter().all(|&b| b == 0)
}

fn and_words(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn insn_selector4(insn: &Instruction) -> Option<[u8; 4]> {
    if insn.opcode.byte == 0x63 {
        insn.imm_as_selector4()
    } else {
        None
    }
}

/// Combine known memory words overlapping `[offset, offset + size)` into one expression.
fn memory_slice_expr(
    arena: &mut Arena,
    mem: &BTreeMap<u64, NodeId>,
    off: NodeId,
    size: NodeId,
) -> NodeId {
    let (Some(start), Some(len)) = (arena.const_u64(off), arena.const_u64(size)) else {
        return UNKNOWN;
    };
    if len == 0 || len > 4096 {
        return UNKNOWN;
    }
    let Some(end) = start.checked_add(len) else {
        return UNKNOWN;
    };
    let mut out = UNKNOWN;
    for value in mem
        .range(start..end)
        .take(MAX_MEM_SLICE_ENTRIES)
        .map(|(_, v)| *v)
    {
        if out == UNKNOWN {
            out = value;
        } else {
            out = arena.add(Kind::Bin("mem", out, value));
        }
    }
    out
}
