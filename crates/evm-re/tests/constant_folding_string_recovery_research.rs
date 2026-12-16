//! Stage-3 research prototype: static string literal, `Error(string)` revert-reason,
//! and constant ABI string return recovery from EVM runtime bytecode.
//!
//! This integration test is deliberately self-contained (only public `evm-re` APIs are reused)
//! so it stays conflict-free with the Wave-1 source-tree workstreams.

use evm_re::cfa::CfaResult;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const ERROR_STRING_SELECTOR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];
const SELECTOR_NAME: [u8; 4] = [0x06, 0xfd, 0xde, 0x03];
const SELECTOR_SYMBOL: [u8; 4] = [0x95, 0xd8, 0x9b, 0x41];
const SELECTOR_VERSION: [u8; 4] = [0x54, 0xfd, 0x4d, 0x50];

const MAX_STACK_DEPTH: usize = 1024;
const MAX_MEM_ADDRESS: usize = 0x1_0000;
const MAX_MEM_BYTES: usize = 4096;
const MAX_SITE_BUFFER: usize = 8192;
const MAX_STRING_BYTES: usize = 4096;
const MAX_COPY_SCAN_BYTES: usize = 32 * 1024;
const MAX_TOTAL_STATES: usize = 512;
const MAX_STATES_PER_BLOCK: usize = 4;

/// Recovery categories, serialized with the exact names from the research brief.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum StringCategory {
    RevertReason,
    ConstantReturn,
    CodecopyLiteral,
    PushLiteral,
}

/// A single sanitized human-readable string recovered from runtime bytecode.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RecoveredString {
    /// UTF-8 validated text with control characters escaped (`\n`, `\t`, `\u00xx`).
    pub text: String,
    /// Exact byte length of the original (un-escaped) payload.
    pub byte_len: usize,
    /// Provenance of the payload bytes: `mstore`, `codecopy` or `push`.
    pub source: String,
    /// PC of the instruction that yields the string (`REVERT`, `RETURN`, `CODECOPY`, `PUSH`).
    pub site_pc: usize,
    /// PC of the write/copy/push instruction that produced the payload bytes, if known.
    pub origin_pc: Option<usize>,
    /// Sorted function selectors whose function body encloses the recovery site.
    pub selectors: Vec<String>,
    /// Memory offset for revert/return payloads, or code offset for CODECOPY literals.
    pub offset: Option<usize>,
}

/// Deterministic category-grouped report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringRecoveryReport {
    pub bytecode_len: usize,
    pub executable_len: usize,
    pub metadata_stripped: bool,
    pub categories: BTreeMap<StringCategory, Vec<RecoveredString>>,
}

impl StringRecoveryReport {
    pub fn entries(&self, category: StringCategory) -> &[RecoveredString] {
        self.categories
            .get(&category)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// Recover strings from raw EVM runtime bytecode.
pub fn recover_strings(raw_bytecode: &[u8]) -> StringRecoveryReport {
    let (exec, metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let mut selectors_by_block: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    let mut function_entries = BTreeSet::new();
    for func in &dispatch.functions {
        function_entries.insert(func.entry_pc);
        let mut reachable = cfg.reachable_from(func.entry_pc, 2_048);
        if dispatch.functions.len() <= 64 {
            let (cfa_reach, _) =
                CfaResult::reachable_from_context_sensitive(&insns, &cfg, func.entry_pc, 1_024);
            reachable.extend(cfa_reach);
        }
        for block_pc in reachable {
            selectors_by_block
                .entry(block_pc)
                .or_default()
                .insert(func.selector.clone());
        }
        selectors_by_block
            .entry(func.entry_pc)
            .or_default()
            .insert(func.selector.clone());
    }
    let selectors_by_block: BTreeMap<usize, Vec<String>> = selectors_by_block
        .into_iter()
        .map(|(pc, set)| (pc, set.into_iter().collect()))
        .collect();

    let mut pc_to_block = BTreeMap::new();
    for block in cfg.blocks.values() {
        for insn in &insns[block.insn_start..block.insn_end] {
            pc_to_block.insert(insn.pc, block.start_pc);
        }
    }

    let mut engine = RecoveryEngine {
        exec,
        raw_len: raw_bytecode.len(),
        selectors_by_block,
        pc_to_block,
        entries: BTreeMap::new(),
        codecopies: BTreeSet::new(),
    };
    for category in [
        StringCategory::RevertReason,
        StringCategory::ConstantReturn,
        StringCategory::CodecopyLiteral,
        StringCategory::PushLiteral,
    ] {
        engine.entries.insert(category, Vec::new());
    }

    engine.run_dataflow(&insns, &cfg, &function_entries);
    engine.run_local_fallbacks(&insns, &cfg);
    engine.scan_push_literals(&insns);
    engine.scan_codecopy_slices();

    let mut categories = engine.entries;
    for entries in categories.values_mut() {
        entries.sort_by(|a, b| {
            (
                a.site_pc,
                a.offset,
                a.source.as_str(),
                a.text.as_str(),
                a.byte_len,
                a.origin_pc,
                a.selectors.as_slice(),
            )
                .cmp(&(
                    b.site_pc,
                    b.offset,
                    b.source.as_str(),
                    b.text.as_str(),
                    b.byte_len,
                    b.origin_pc,
                    b.selectors.as_slice(),
                ))
        });
        entries.dedup();
    }

    StringRecoveryReport {
        bytecode_len: raw_bytecode.len(),
        executable_len: exec.len(),
        metadata_stripped: metadata.is_some(),
        categories,
    }
}

/// Deterministic compact JSON serialization of a [`StringRecoveryReport`].
pub fn report_json(report: &StringRecoveryReport) -> String {
    serde_json::to_string(report).expect("StringRecoveryReport is always serializable")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Zero,
    Mstore,
    Mstore8,
    Codecopy,
}

impl Origin {
    fn source_name(self) -> &'static str {
        match self {
            Origin::Zero | Origin::Mstore | Origin::Mstore8 => "mstore",
            Origin::Codecopy => "codecopy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct MemByte {
    value: u8,
    origin: Origin,
    pc: usize,
}

impl Default for MemByte {
    fn default() -> Self {
        Self {
            value: 0,
            origin: Origin::Zero,
            pc: 0,
        }
    }
}

type Word = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
struct AbsState {
    stack: Vec<Option<Word>>,
    memory: BTreeMap<usize, MemByte>,
}

impl Default for AbsState {
    fn default() -> Self {
        // Model Solidity's conventional initial free-memory pointer (`mem[0x40] = 0x80`).
        // Runtime bytecode normally initializes it in the prologue, but seeding the abstract
        // state keeps local fallback witnesses (and isolated function entries) precise when
        // they read `MLOAD(0x40)`.
        let mut memory = BTreeMap::new();
        for (i, &value) in word_from_usize(0x80).iter().enumerate() {
            memory.insert(
                0x40 + i,
                MemByte {
                    value,
                    origin: Origin::Zero,
                    pc: 0,
                },
            );
        }
        Self {
            stack: Vec::new(),
            memory,
        }
    }
}

impl AbsState {
    fn pop(&mut self) -> Option<Word> {
        self.stack.pop().flatten()
    }

    fn pop_any(&mut self) {
        if self.stack.pop().is_none() {
            // Empty stack: every consumer in this abstract domain treats it as unknown.
        }
    }

    fn push(&mut self, value: Option<Word>) {
        self.stack.push(value);
        if self.stack.len() > MAX_STACK_DEPTH {
            let drop_n = self.stack.len() - MAX_STACK_DEPTH;
            self.stack.drain(0..drop_n);
        }
    }

    fn clear_memory(&mut self) {
        self.memory.clear();
    }

    fn write_byte(&mut self, addr: usize, byte: u8, origin: Origin, pc: usize) {
        if addr >= MAX_MEM_ADDRESS {
            return;
        }
        if !self.memory.contains_key(&addr) && self.memory.len() >= MAX_MEM_BYTES {
            return;
        }
        self.memory.insert(
            addr,
            MemByte {
                value: byte,
                origin,
                pc,
            },
        );
    }

    fn invalidate_range(&mut self, start: usize, len: usize) {
        for addr in start..start.saturating_add(len).min(MAX_MEM_ADDRESS) {
            self.memory.remove(&addr);
        }
    }

    fn read_word(&self, offset: usize) -> Option<Word> {
        if offset >= MAX_MEM_ADDRESS || offset.saturating_add(32) > MAX_MEM_ADDRESS {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self
                .memory
                .get(&(offset + i))
                .copied()
                .unwrap_or_default()
                .value;
        }
        Some(out)
    }
}

struct RecoveryEngine<'a> {
    exec: &'a [u8],
    raw_len: usize,
    selectors_by_block: BTreeMap<usize, Vec<String>>,
    pc_to_block: BTreeMap<usize, usize>,
    entries: BTreeMap<StringCategory, Vec<RecoveredString>>,
    codecopies: BTreeSet<(usize, usize, usize)>,
}

impl<'a> RecoveryEngine<'a> {
    fn add(&mut self, category: StringCategory, entry: RecoveredString) {
        if let Some(list) = self.entries.get_mut(&category) {
            list.push(entry);
        }
    }

    fn selectors_for_pc(&self, pc: usize) -> Vec<String> {
        self.pc_to_block
            .get(&pc)
            .and_then(|block_pc| self.selectors_by_block.get(block_pc))
            .cloned()
            .unwrap_or_default()
    }

    fn run_dataflow(
        &mut self,
        insns: &[Instruction],
        cfg: &ControlFlowGraph,
        function_entries: &BTreeSet<usize>,
    ) {
        let mut queue: VecDeque<(usize, AbsState)> = VecDeque::new();
        let mut seen: BTreeMap<usize, Vec<AbsState>> = BTreeMap::new();
        let mut seeds = BTreeSet::new();
        if cfg.blocks.contains_key(&0) {
            seeds.insert(0usize);
        }
        for &entry in function_entries {
            if cfg.blocks.contains_key(&entry) {
                seeds.insert(entry);
            }
        }
        for seed in seeds {
            enqueue_state(&mut queue, &mut seen, seed, AbsState::default());
        }

        let mut processed = 0usize;
        while let Some((block_pc, mut state)) = queue.pop_front() {
            if processed >= MAX_TOTAL_STATES {
                break;
            }
            processed += 1;
            let Some(block) = cfg.blocks.get(&block_pc) else {
                continue;
            };
            for insn in &insns[block.insn_start..block.insn_end] {
                self.step_insn(&mut state, insn);
            }
            for edge in &block.edges {
                enqueue_state(&mut queue, &mut seen, edge.target_pc, state.clone());
            }
        }
    }

    fn run_local_fallbacks(&mut self, insns: &[Instruction], cfg: &ControlFlowGraph) {
        for block in cfg.blocks.values() {
            let offers_local_witness = (block.insn_start..block.insn_end).any(|idx| {
                matches!(
                    insns[idx].opcode.byte,
                    0x39 | 0x51 | 0x52 | 0x53 | 0x5e | 0xf3 | 0xfd
                )
            });
            if !offers_local_witness {
                continue;
            }
            let mut state = AbsState::default();
            for insn in &insns[block.insn_start..block.insn_end] {
                self.step_insn(&mut state, insn);
            }
        }
    }

    fn step_insn(&mut self, state: &mut AbsState, insn: &Instruction) {
        let byte = insn.opcode.byte;
        match byte {
            0x00 | 0xfe | 0xff => {}
            0x01 => {
                // ADD
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).map(|(x, y)| word_add(&x, &y)));
            }
            0x02 => {
                // MUL
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).and_then(|(x, y)| word_mul_small(&x, &y)));
            }
            0x03 => {
                // SUB (top - second)
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).map(|(x, y)| word_sub(&x, &y)));
            }
            0x04 => {
                // DIV (top / second)
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).and_then(|(x, y)| word_div_small(&x, &y)));
            }
            0x06 => {
                // MOD
                let a = state.pop();
                let b = state.pop();
                let out = a.zip(b).and_then(|(x, y)| {
                    let xv = word_to_u128(&x)?;
                    let yv = word_to_u128(&y)?;
                    if yv == 0 {
                        Some([0u8; 32])
                    } else {
                        Some(word_from_u128(xv % yv))
                    }
                });
                state.push(out);
            }
            0x10 => {
                // LT (top < second)
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).map(|(x, y)| word_bool(word_lt(&x, &y))));
            }
            0x11 => {
                // GT (top > second)
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).map(|(x, y)| word_bool(word_lt(&y, &x))));
            }
            0x14 => {
                // EQ
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).map(|(x, y)| word_bool(x == y)));
            }
            0x15 => {
                // ISZERO
                let a = state.pop();
                state.push(a.map(|x| word_bool(word_is_zero(&x))));
            }
            0x16 => {
                // AND
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).map(|(x, y)| word_bitwise(&x, &y, |p, q| p & q)));
            }
            0x17 => {
                // OR
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).map(|(x, y)| word_bitwise(&x, &y, |p, q| p | q)));
            }
            0x18 => {
                // XOR
                let a = state.pop();
                let b = state.pop();
                state.push(a.zip(b).map(|(x, y)| word_bitwise(&x, &y, |p, q| p ^ q)));
            }
            0x19 => {
                // NOT
                let a = state.pop();
                state.push(a.map(|x| {
                    let mut out = [0u8; 32];
                    for (o, v) in out.iter_mut().zip(x.iter()) {
                        *o = !*v;
                    }
                    out
                }));
            }
            0x1b => {
                // SHL: top = shift, second = value
                let shift = state.pop();
                let value = state.pop();
                state.push(shift.zip(value).map(|(s, v)| {
                    word_to_usize(&s)
                        .map(|n| word_shl(&v, n))
                        .unwrap_or([0u8; 32])
                }));
            }
            0x1c => {
                // SHR: top = shift, second = value
                let shift = state.pop();
                let value = state.pop();
                state.push(shift.zip(value).map(|(s, v)| {
                    word_to_usize(&s)
                        .map(|n| word_shr(&v, n))
                        .unwrap_or([0u8; 32])
                }));
            }
            0x20 => {
                // KECCAK256
                state.pop_any();
                state.pop_any();
                state.push(None);
            }
            0x34 => {
                // CALLVALUE
                state.push(None);
            }
            0x35 => {
                // CALLDATALOAD
                state.pop_any();
                state.push(None);
            }
            0x36 => {
                // CALLDATASIZE
                state.push(None);
            }
            0x37 | 0x3e => {
                // CALLDATACOPY / RETURNDATACOPY: dynamic source bytes
                state.pop_any();
                state.pop_any();
                state.pop_any();
                state.clear_memory();
            }
            0x38 => {
                // CODESIZE sees the full runtime bytecode, including any metadata tail.
                state.push(Some(word_from_usize(self.raw_len)));
            }
            0x39 => {
                // CODECOPY: top = dest, second = code offset, third = size
                let dest = state.pop();
                let src = state.pop();
                let size = state.pop();
                self.handle_codecopy(state, insn.pc, dest, src, size);
            }
            0x3d => {
                // RETURNDATASIZE
                state.push(None);
            }
            0x50 => {
                // POP
                state.pop_any();
            }
            0x51 => {
                // MLOAD
                let offset = state.pop();
                let value = offset
                    .and_then(|o| word_to_usize(&o))
                    .and_then(|o| state.read_word(o));
                state.push(value);
            }
            0x52 => {
                // MSTORE: top = offset, second = value
                let offset = state.pop();
                let value = state.pop();
                let Some(off) = offset.and_then(|o| word_to_usize(&o)) else {
                    state.clear_memory();
                    return;
                };
                if off >= MAX_MEM_ADDRESS {
                    return;
                }
                match value {
                    Some(word) => {
                        for (i, byte) in word.iter().enumerate() {
                            state.write_byte(off + i, *byte, Origin::Mstore, insn.pc);
                        }
                    }
                    None => state.invalidate_range(off, 32),
                }
            }
            0x53 => {
                // MSTORE8: top = offset, second = value
                let offset = state.pop();
                let value = state.pop();
                let Some(off) = offset.and_then(|o| word_to_usize(&o)) else {
                    state.clear_memory();
                    return;
                };
                if off >= MAX_MEM_ADDRESS {
                    return;
                }
                match value {
                    Some(word) => state.write_byte(off, word[31], Origin::Mstore8, insn.pc),
                    None => state.invalidate_range(off, 1),
                }
            }
            0x54 => {
                // SLOAD
                state.pop_any();
                state.push(None);
            }
            0x55 => {
                // SSTORE
                state.pop_any();
                state.pop_any();
            }
            0x56 => {
                // JUMP
                state.pop_any();
            }
            0x57 => {
                // JUMPI
                state.pop_any();
                state.pop_any();
            }
            0x58 => {
                // PC
                state.push(Some(word_from_usize(insn.pc)));
            }
            0x59 | 0x5a => {
                // MSIZE / GAS
                state.push(None);
            }
            0x5b => {}
            0x5e => {
                // MCOPY: top = dest, second = src, third = size
                let dest = state.pop();
                let src = state.pop();
                let size = state.pop();
                let params = dest.zip(src).zip(size).and_then(|((d, s), n)| {
                    Some((word_to_usize(&d)?, word_to_usize(&s)?, word_to_usize(&n)?))
                });
                match params {
                    Some((d, s, n)) if n <= MAX_MEM_BYTES => {
                        let mut copied = Vec::with_capacity(n);
                        for i in 0..n {
                            copied.push(
                                state
                                    .memory
                                    .get(&s.saturating_add(i))
                                    .copied()
                                    .unwrap_or_default(),
                            );
                        }
                        for (i, b) in copied.into_iter().enumerate() {
                            if d.saturating_add(i) < MAX_MEM_ADDRESS
                                && (state.memory.contains_key(&(d + i))
                                    || state.memory.len() < MAX_MEM_BYTES)
                            {
                                state.memory.insert(d + i, b);
                            }
                        }
                    }
                    _ => state.clear_memory(),
                }
            }
            0x5f => {
                // PUSH0
                state.push(Some([0u8; 32]));
            }
            0x60..=0x7f => {
                // PUSH1..PUSH32
                state.push(insn.imm_as_word32());
            }
            0x80..=0x8f => {
                // DUP1..DUP16
                let depth = (byte - 0x80) as usize;
                let value = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth]
                } else {
                    None
                };
                state.push(value);
            }
            0x90..=0x9f => {
                // SWAP1..SWAP16
                let depth = (byte - 0x90 + 1) as usize;
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0xf3 => {
                // RETURN(offset, size)
                let offset = state.pop();
                let size = state.pop();
                self.handle_return(state, insn.pc, offset, size);
            }
            0xfd => {
                // REVERT(offset, size)
                let offset = state.pop();
                let size = state.pop();
                self.handle_revert(state, insn.pc, offset, size);
            }
            _ => {
                if !insn.opcode.is_terminator {
                    for _ in 0..insn.opcode.inputs {
                        state.pop_any();
                    }
                    for _ in 0..insn.opcode.outputs {
                        state.push(None);
                    }
                }
            }
        }
    }

    fn handle_codecopy(
        &mut self,
        state: &mut AbsState,
        pc: usize,
        dest: Option<Word>,
        src: Option<Word>,
        size: Option<Word>,
    ) {
        let dest_usize = dest.and_then(|d| word_to_usize(&d));
        let src_usize = src.and_then(|s| word_to_usize(&s));
        let size_usize = size.and_then(|n| word_to_usize(&n));

        if let (Some(s), Some(n)) = (src_usize, size_usize)
            && n > 0
            && n <= MAX_COPY_SCAN_BYTES
        {
            self.codecopies.insert((pc, s, n));
        }

        let Some(d) = dest_usize else {
            state.clear_memory();
            return;
        };
        let Some(n) = size_usize else {
            state.clear_memory();
            return;
        };
        if n > MAX_MEM_BYTES || d >= MAX_MEM_ADDRESS {
            return;
        }
        let Some(s) = src_usize else {
            state.invalidate_range(d, n);
            return;
        };
        let exec = self.exec;
        let exec_len = exec.len();
        if s >= exec_len {
            // Source beyond executable code: zero-fill rather than emitting stripped metadata.
            for i in 0..n {
                state.write_byte(d + i, 0, Origin::Codecopy, pc);
            }
            return;
        }
        for i in 0..n {
            let idx = s.saturating_add(i);
            let byte = if idx < exec_len { exec[idx] } else { 0 };
            state.write_byte(d + i, byte, Origin::Codecopy, pc);
        }
    }

    fn handle_revert(
        &mut self,
        state: &AbsState,
        pc: usize,
        offset: Option<Word>,
        size: Option<Word>,
    ) {
        let Some(off) = offset.and_then(|o| word_to_usize(&o)) else {
            return;
        };
        let Some(size) = size.and_then(|n| word_to_usize(&n)) else {
            return;
        };
        if size == 0 || size > MAX_SITE_BUFFER || off.checked_add(size).is_none() {
            return;
        }
        let buf = read_memory_slice(state, off, size);
        let values: Vec<u8> = buf.iter().map(|b| b.value).collect();
        if values.len() < 4 + 64 || values[..4] != ERROR_STRING_SELECTOR {
            return;
        }
        let Some(decoded) = decode_abi_string_bytes(&values[4..]) else {
            return;
        };
        let data_start_in_buf = 4usize + 64;
        let Some(data_end) = data_start_in_buf.checked_add(decoded.byte_len) else {
            return;
        };
        let Some(data_mem) = buf.get(data_start_in_buf..data_end) else {
            return;
        };
        let (source, origin_pc) = classify_origin(data_mem);
        self.add(
            StringCategory::RevertReason,
            RecoveredString {
                text: decoded.text,
                byte_len: decoded.byte_len,
                source: source.source_name().to_string(),
                site_pc: pc,
                origin_pc,
                selectors: self.selectors_for_pc(pc),
                offset: Some(off),
            },
        );
    }

    fn handle_return(
        &mut self,
        state: &AbsState,
        pc: usize,
        offset: Option<Word>,
        size: Option<Word>,
    ) {
        let Some(off) = offset.and_then(|o| word_to_usize(&o)) else {
            return;
        };
        let Some(size) = size.and_then(|n| word_to_usize(&n)) else {
            return;
        };
        if size == 0 || size > MAX_SITE_BUFFER || off.checked_add(size).is_none() {
            return;
        }
        let buf = read_memory_slice(state, off, size);
        let values: Vec<u8> = buf.iter().map(|b| b.value).collect();
        if size >= 64
            && let Some(decoded) = decode_abi_string_bytes(&values)
        {
            let data_start = 64usize;
            let Some(data_end) = data_start.checked_add(decoded.byte_len) else {
                return;
            };
            let Some(data_mem) = buf.get(data_start..data_end) else {
                return;
            };
            let (source, origin_pc) = classify_origin(data_mem);
            self.add(
                StringCategory::ConstantReturn,
                RecoveredString {
                    text: decoded.text,
                    byte_len: decoded.byte_len,
                    source: source.source_name().to_string(),
                    site_pc: pc,
                    origin_pc,
                    selectors: self.selectors_for_pc(pc),
                    offset: Some(off),
                },
            );
            return;
        }
        // Legacy tokens (e.g. MakerDAO-style `name()`/`symbol()`) return a raw right-zero-padded
        // `bytes32` instead of an ABI dynamic `string`.
        if size == 32
            && let Some(decoded) = decode_bytes32_string(&values)
        {
            let Some(data_mem) = buf.get(..decoded.byte_len) else {
                return;
            };
            let (source, origin_pc) = classify_origin(data_mem);
            self.add(
                StringCategory::ConstantReturn,
                RecoveredString {
                    text: decoded.text,
                    byte_len: decoded.byte_len,
                    source: source.source_name().to_string(),
                    site_pc: pc,
                    origin_pc,
                    selectors: self.selectors_for_pc(pc),
                    offset: Some(off),
                },
            );
        }
    }

    fn scan_push_literals(&mut self, insns: &[Instruction]) {
        for insn in insns {
            if !(0x60..=0x7f).contains(&insn.opcode.byte) {
                continue;
            }
            let trimmed = trim_trailing_zeros(&insn.immediate);
            if trimmed.is_empty() {
                continue;
            }
            let Some(text) = decode_literal_text(trimmed) else {
                continue;
            };
            let selectors = self.selectors_for_pc(insn.pc);
            self.add(
                StringCategory::PushLiteral,
                RecoveredString {
                    text,
                    byte_len: trimmed.len(),
                    source: "push".to_string(),
                    site_pc: insn.pc,
                    origin_pc: Some(insn.pc),
                    selectors,
                    offset: None,
                },
            );
        }
    }

    fn scan_codecopy_slices(&mut self) {
        let slices: Vec<(usize, usize, usize)> = self.codecopies.iter().copied().collect();
        for (pc, src, size) in slices {
            let exec = self.exec;
            if src >= exec.len() || size == 0 {
                continue;
            }
            let start = src;
            let end = src
                .saturating_add(size)
                .min(exec.len())
                .min(src.saturating_add(MAX_COPY_SCAN_BYTES));
            if end <= start {
                continue;
            }
            let selectors = self.selectors_for_pc(pc);
            let runs = extract_literal_runs(&exec[start..end]);
            for run in runs {
                self.add(
                    StringCategory::CodecopyLiteral,
                    RecoveredString {
                        text: run.text,
                        byte_len: run.byte_len,
                        source: "codecopy".to_string(),
                        site_pc: pc,
                        origin_pc: Some(pc),
                        selectors: selectors.clone(),
                        offset: Some(start + run.rel_offset),
                    },
                );
            }
        }
    }
}

fn enqueue_state(
    queue: &mut VecDeque<(usize, AbsState)>,
    seen: &mut BTreeMap<usize, Vec<AbsState>>,
    block_pc: usize,
    state: AbsState,
) {
    let list = seen.entry(block_pc).or_default();
    if list.len() >= MAX_STATES_PER_BLOCK || list.iter().any(|existing| existing == &state) {
        return;
    }
    list.push(state.clone());
    queue.push_back((block_pc, state));
}

fn read_memory_slice(state: &AbsState, offset: usize, size: usize) -> Vec<MemByte> {
    let mut out = Vec::with_capacity(size);
    for i in 0..size {
        out.push(
            state
                .memory
                .get(&offset.saturating_add(i))
                .copied()
                .unwrap_or_default(),
        );
    }
    out
}

fn classify_origin(data: &[MemByte]) -> (Origin, Option<usize>) {
    let mut codecopy = 0usize;
    let mut mstore = 0usize;
    let mut first_pc = None;
    for byte in data {
        match byte.origin {
            Origin::Codecopy => {
                codecopy += 1;
                if first_pc.is_none() {
                    first_pc = Some(byte.pc);
                }
            }
            Origin::Mstore | Origin::Mstore8 => {
                mstore += 1;
                if first_pc.is_none() {
                    first_pc = Some(byte.pc);
                }
            }
            Origin::Zero => {}
        }
    }
    let origin = if codecopy > 0 && codecopy >= mstore {
        Origin::Codecopy
    } else if mstore > 0 {
        Origin::Mstore
    } else {
        Origin::Zero
    };
    (origin, first_pc)
}

struct DecodedAbiString {
    text: String,
    byte_len: usize,
}

/// Decode a standard ABI-encoded single `string` payload (`head offset = 0x20`, length word,
/// UTF-8 data padded in 32-byte words). Malicious/truncated lengths are rejected without
/// allocation or overflow.
fn decode_abi_string_bytes(payload: &[u8]) -> Option<DecodedAbiString> {
    if payload.len() < 64 {
        return None;
    }
    let offset_word = read_word_at(payload, 0)?;
    if word_to_usize(&offset_word)? != 0x20 {
        return None;
    }
    let length_word = read_word_at(payload, 32)?;
    let len = word_to_usize(&length_word)?;
    if len > MAX_STRING_BYTES {
        return None;
    }
    let data_start = 64usize;
    let remaining = payload.len().checked_sub(data_start)?;
    if len > remaining {
        return None;
    }
    let raw = &payload[data_start..data_start + len];
    let text = if raw.is_empty() {
        String::new()
    } else {
        decode_utf8_abi_text(raw)?
    };
    Some(DecodedAbiString {
        text,
        byte_len: len,
    })
}

/// Decode a legacy right-zero-padded raw `bytes32` return value (e.g. `"Maker\0\0..."`,
/// `"MKR\0\0..."`) as a short UTF-8 string.
fn decode_bytes32_string(raw: &[u8]) -> Option<DecodedAbiString> {
    if raw.len() != 32 {
        return None;
    }
    let trimmed = trim_trailing_zeros(raw);
    if trimmed.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(trimmed).ok()?;
    let char_count = text.chars().count();
    if char_count < 2 {
        return None;
    }
    let mut letters = 0usize;
    let mut distinct = BTreeSet::new();
    for ch in text.chars() {
        if ch == '\0' || ch.is_control() || is_unsafe_format_char(ch) {
            return None;
        }
        if (ch.is_whitespace() || ch.is_ascii()) && !ch.is_ascii_graphic() && ch != ' ' {
            return None;
        }
        distinct.insert(ch);
        if ch.is_alphabetic() {
            letters += 1;
        }
    }
    if letters == 0 || distinct.len() < 2 {
        return None;
    }
    if char_count < 4 && !text.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    if looks_like_hex_blob(text) {
        return None;
    }
    Some(DecodedAbiString {
        text: sanitize_control_chars(text),
        byte_len: trimmed.len(),
    })
}

fn read_word_at(buf: &[u8], offset: usize) -> Option<Word> {
    let slice = buf.get(offset..offset.checked_add(32)?)?;
    let mut word = [0u8; 32];
    word.copy_from_slice(slice);
    Some(word)
}

fn decode_utf8_abi_text(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    if text.is_empty() {
        return None;
    }
    let mut total = 0usize;
    let mut graphic = 0usize;
    let mut alnum = 0usize;
    let mut controls = 0usize;
    for ch in text.chars() {
        total += 1;
        if ch == '\0' {
            return None;
        }
        if ch.is_control() {
            controls += 1;
        } else {
            graphic += 1;
            if ch.is_alphanumeric() {
                alnum += 1;
            }
        }
    }
    if total == 0 || alnum == 0 {
        return None;
    }
    // Reject binary-ish valid UTF-8 (mostly control characters); allow a few escaped controls.
    if graphic * 100 < total * 80 {
        return None;
    }
    if controls > 0 && graphic * 100 < total * 85 {
        return None;
    }
    Some(sanitize_control_chars(text))
}

fn is_unsafe_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Escape control characters and bidi/format controls (never panics; input is strict UTF-8).
pub fn sanitize_control_chars(text: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() || is_unsafe_format_char(c) => {
                let code = c as u32;
                if code <= 0xffff {
                    let _ = write!(&mut out, "\\u{code:04x}");
                } else {
                    let _ = write!(&mut out, "\\u{{{code:x}}}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

struct LiteralRun {
    rel_offset: usize,
    byte_len: usize,
    text: String,
}

fn extract_literal_runs(slice: &[u8]) -> Vec<LiteralRun> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < slice.len() {
        let start = i;
        let mut end = i;
        while end < slice.len() {
            let Some((ch, width)) = decode_next_printable_char(slice, end) else {
                break;
            };
            if !is_literal_char(ch) {
                break;
            }
            end += width;
        }
        if end > start {
            if let Some(run) = decode_literal_text(&slice[start..end]) {
                out.push(LiteralRun {
                    rel_offset: start,
                    byte_len: end - start,
                    text: run,
                });
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn decode_next_printable_char(bytes: &[u8], pos: usize) -> Option<(char, usize)> {
    let first = *bytes.get(pos)?;
    if first < 0x80 {
        return Some((first as char, 1));
    }
    let width = match first {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    let end = pos.checked_add(width)?;
    let chunk = bytes.get(pos..end)?;
    let s = std::str::from_utf8(chunk).ok()?;
    let mut chars = s.chars();
    let ch = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    Some((ch, width))
}

fn is_literal_char(ch: char) -> bool {
    if ch.is_control() || ch == '\0' || ch == '\u{fffd}' {
        return false;
    }
    if ch.is_ascii() {
        ch == ' ' || ch.is_ascii_graphic()
    } else {
        !ch.is_whitespace()
    }
}

fn decode_literal_text(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let char_count = text.chars().count();
    if char_count < 4 {
        return None;
    }
    let mut letters = 0usize;
    let mut alnum = 0usize;
    let mut distinct = BTreeSet::new();
    for ch in text.chars() {
        if ch.is_control() || ch == '\0' {
            return None;
        }
        distinct.insert(ch);
        if ch.is_alphabetic() {
            letters += 1;
        }
        if ch.is_alphanumeric() {
            alnum += 1;
        }
    }
    if letters == 0 || alnum < 2 || distinct.len() < 2 {
        return None;
    }
    if char_count == 4 && !text.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    if looks_like_hex_blob(text) {
        return None;
    }
    Some(sanitize_control_chars(text))
}

fn looks_like_hex_blob(text: &str) -> bool {
    let body = text.strip_prefix("0x").unwrap_or(text);
    body.len() >= 7
        && body.chars().all(|c| c.is_ascii_hexdigit())
        && text.chars().any(|c| c.is_ascii_alphabetic())
}

fn trim_trailing_zeros(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    &bytes[..end]
}

fn word_zero() -> Word {
    [0u8; 32]
}

fn word_from_usize(v: usize) -> Word {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&(v as u64).to_be_bytes());
    word
}

fn word_from_u128(v: u128) -> Word {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&v.to_be_bytes());
    word
}

fn word_to_usize(word: &Word) -> Option<usize> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..]);
    let value = u64::from_be_bytes(tail);
    usize::try_from(value).ok()
}

fn word_to_u128(word: &Word) -> Option<u128> {
    if word[..16].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 16];
    tail.copy_from_slice(&word[16..]);
    Some(u128::from_be_bytes(tail))
}

fn word_bool(value: bool) -> Word {
    let mut word = [0u8; 32];
    word[31] = u8::from(value);
    word
}

fn word_is_zero(word: &Word) -> bool {
    word.iter().all(|&b| b == 0)
}

fn word_lt(a: &Word, b: &Word) -> bool {
    a < b
}

fn word_add(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn word_mul_small(a: &Word, b: &Word) -> Option<Word> {
    let av = word_to_u128(a)?;
    let bv = word_to_u128(b)?;
    av.checked_mul(bv).map(word_from_u128)
}

fn word_div_small(a: &Word, b: &Word) -> Option<Word> {
    let bv = word_to_u128(b)?;
    if bv == 0 {
        return Some(word_zero());
    }
    let av = word_to_u128(a)?;
    Some(word_from_u128(av / bv))
}

fn word_bitwise(a: &Word, b: &Word, op: impl Fn(u8, u8) -> u8) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = op(a[i], b[i]);
    }
    out
}

fn word_shl(value: &Word, shift: usize) -> Word {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        let hi = if src < 32 { value[src] as u16 } else { 0 };
        let lo = if src + 1 < 32 {
            value[src + 1] as u16
        } else {
            0
        };
        *slot = if bit_shift == 0 {
            hi as u8
        } else {
            ((hi << bit_shift) | (lo >> (8 - bit_shift))) as u8
        };
    }
    out
}

fn word_shr(value: &Word, shift: usize) -> Word {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        if i < byte_shift {
            *slot = 0;
            continue;
        }
        let src = i - byte_shift;
        let hi = value[src] as u16;
        let prev = if src > 0 { value[src - 1] as u16 } else { 0 };
        *slot = if bit_shift == 0 {
            hi as u8
        } else {
            ((hi >> bit_shift) | (prev << (8 - bit_shift))) as u8
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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

        fn push_bytes(&mut self, bytes: &[u8]) {
            assert!(!bytes.is_empty() && bytes.len() <= 32);
            self.code.push(0x5f + bytes.len() as u8);
            self.code.extend_from_slice(bytes);
        }

        fn push_usize(&mut self, value: usize) {
            let bytes = (value as u64).to_be_bytes();
            let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
            self.push_bytes(&bytes[first..]);
        }

        fn push_u32(&mut self, value: u32) {
            self.push_bytes(&value.to_be_bytes());
        }

        fn push_word(&mut self, word: &Word) {
            self.code.push(0x7f);
            self.code.extend_from_slice(word);
        }

        fn push_label(&mut self, label: &str) {
            self.code.push(0x61); // PUSH2
            let imm_pc = self.code.len();
            self.code.extend_from_slice(&[0, 0]);
            self.fixups.push((imm_pc, label.to_string()));
        }

        fn label(&mut self, name: &str) {
            assert!(
                self.labels
                    .insert(name.to_string(), self.code.len())
                    .is_none()
            );
        }

        fn append_data(&mut self, data: &[u8]) {
            self.code.extend_from_slice(data);
        }

        fn finish(mut self) -> Vec<u8> {
            for (imm_pc, label) in self.fixups {
                let target = *self.labels.get(&label).expect("label defined");
                assert!(target <= u16::MAX as usize);
                self.code[imm_pc..imm_pc + 2].copy_from_slice(&(target as u16).to_be_bytes());
            }
            self.code
        }
    }

    fn emit_standard_dispatcher(asm: &mut Asm, selectors: &[(u32, &str)]) {
        asm.push_usize(0);
        asm.op(0x35); // CALLDATALOAD
        asm.push_usize(0xe0);
        asm.op(0x1c); // SHR -> 4-byte selector
        for (selector, label) in selectors {
            asm.op(0x80); // DUP1
            asm.push_u32(*selector);
            asm.op(0x14); // EQ
            asm.push_label(label);
            asm.op(0x57); // JUMPI
        }
        asm.push_usize(0);
        asm.push_usize(0);
        asm.op(0xfd); // bare fallback REVERT(0, 0)
    }

    fn emit_mstore_word(asm: &mut Asm, offset: usize, word: &Word) {
        asm.push_word(word);
        asm.push_usize(offset);
        asm.op(0x52); // MSTORE
    }

    fn padded_words(data: &[u8]) -> Vec<Word> {
        if data.is_empty() {
            return vec![[0u8; 32]];
        }
        data.chunks(32)
            .map(|chunk| {
                let mut word = [0u8; 32];
                word[..chunk.len()].copy_from_slice(chunk);
                word
            })
            .collect()
    }

    #[derive(Clone, Copy, Debug)]
    enum ErrorLayout {
        Push32,
        Shl224,
        MstoreMinus28,
    }

    fn emit_error_selector_layout(asm: &mut Asm, layout: ErrorLayout, ptr: usize) {
        match layout {
            ErrorLayout::Push32 => {
                let mut word = [0u8; 32];
                word[..4].copy_from_slice(&ERROR_STRING_SELECTOR);
                emit_mstore_word(asm, ptr, &word);
            }
            ErrorLayout::Shl224 => {
                // Yul `--via-ir` form: shl(224, 0x08c379a0).
                asm.push_bytes(&ERROR_STRING_SELECTOR);
                asm.push_usize(0xe0);
                asm.op(0x1b); // SHL
                asm.push_usize(ptr);
                asm.op(0x52); // MSTORE
            }
            ErrorLayout::MstoreMinus28 => {
                // `MSTORE(ptr - 28, PUSH4 0x08c379a0)` right-aligns the selector.
                asm.push_bytes(&ERROR_STRING_SELECTOR);
                asm.push_usize(28);
                asm.push_usize(ptr);
                asm.op(0x03); // SUB: ptr - 28
                asm.op(0x52); // MSTORE
            }
        }
    }

    fn emit_error_header_at(asm: &mut Asm, layout: ErrorLayout, ptr: usize, payload_len: usize) {
        emit_error_selector_layout(asm, layout, ptr);
        let mut offset_word = [0u8; 32];
        offset_word[31] = 0x20;
        emit_mstore_word(asm, ptr + 4, &offset_word);
        emit_mstore_word(asm, ptr + 36, &word_from_usize(payload_len));
    }

    fn emit_error_header(asm: &mut Asm, payload_len: usize) {
        emit_error_header_at(asm, ErrorLayout::Shl224, 0, payload_len);
    }

    fn emit_revert_string_mstore_at(asm: &mut Asm, layout: ErrorLayout, ptr: usize, reason: &str) {
        emit_error_header_at(asm, layout, ptr, reason.len());
        let words = padded_words(reason.as_bytes());
        for (i, word) in words.iter().enumerate() {
            emit_mstore_word(asm, ptr + 68 + i * 32, word);
        }
        let total = 68 + words.len() * 32;
        asm.push_usize(total);
        asm.push_usize(ptr);
        asm.op(0xfd);
    }

    fn emit_revert_string_mstore(asm: &mut Asm, reason: &str) {
        emit_revert_string_mstore_at(asm, ErrorLayout::Shl224, 0, reason);
    }

    fn emit_revert_string_codecopy(asm: &mut Asm, reason: &str, data_label: &str) {
        emit_error_header(asm, reason.len());
        let words = padded_words(reason.as_bytes());
        asm.push_usize(reason.len());
        asm.push_label(data_label);
        asm.push_usize(0x44);
        asm.op(0x39); // CODECOPY
        let total = 0x44 + words.len() * 32;
        asm.push_usize(total);
        asm.push_usize(0);
        asm.op(0xfd);
    }

    fn emit_return_string_at(asm: &mut Asm, ptr: usize, value: &str) {
        let mut offset_word = [0u8; 32];
        offset_word[31] = 0x20;
        emit_mstore_word(asm, ptr, &offset_word);
        emit_mstore_word(asm, ptr + 32, &word_from_usize(value.len()));
        let words = if value.is_empty() {
            Vec::new()
        } else {
            padded_words(value.as_bytes())
        };
        for (i, word) in words.iter().enumerate() {
            emit_mstore_word(asm, ptr + 64 + i * 32, word);
        }
        let total = 64 + words.len() * 32;
        asm.push_usize(total);
        asm.push_usize(ptr);
        asm.op(0xf3); // RETURN
    }

    fn emit_return_string(asm: &mut Asm, value: &str) {
        emit_return_string_at(asm, 0, value);
    }

    fn abi_string_payload(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut offset_word = [0u8; 32];
        offset_word[31] = 0x20;
        out.extend_from_slice(&offset_word);
        out.extend_from_slice(&word_from_usize(value.len()));
        if !value.is_empty() {
            for word in padded_words(value.as_bytes()) {
                out.extend_from_slice(&word);
            }
        }
        out
    }

    fn a2_solidity_metadata(ipfs_payload: &[u8; 34]) -> Vec<u8> {
        let mut cbor = Vec::new();
        cbor.push(0xa2); // map(2)
        cbor.extend_from_slice(&[0x64]);
        cbor.extend_from_slice(b"ipfs");
        cbor.extend_from_slice(&[0x58, 0x22]);
        cbor.extend_from_slice(ipfs_payload);
        cbor.extend_from_slice(&[0x64]);
        cbor.extend_from_slice(b"solc");
        cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x1a]);
        let len = cbor.len() as u16;
        cbor.extend_from_slice(&len.to_be_bytes());
        cbor
    }

    fn a2_solidity_bzzr_metadata(digest: &[u8; 32]) -> Vec<u8> {
        let mut cbor = Vec::new();
        cbor.push(0xa2); // map(2)
        cbor.push(0x65);
        cbor.extend_from_slice(b"bzzr1");
        cbor.extend_from_slice(&[0x58, 0x20]);
        cbor.extend_from_slice(digest);
        cbor.push(0x64);
        cbor.extend_from_slice(b"solc");
        cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x1a]);
        let len = cbor.len() as u16;
        cbor.extend_from_slice(&len.to_be_bytes());
        cbor
    }

    fn vyper_map_metadata(version: [u8; 3]) -> Vec<u8> {
        assert!(version.iter().all(|&b| b < 24));
        let mut cbor = Vec::new();
        cbor.push(0xa1); // map(1)
        cbor.push(0x65); // text(5)
        cbor.extend_from_slice(b"vyper");
        cbor.push(0x83); // array(3)
        cbor.extend_from_slice(&version);
        let len = cbor.len() as u16;
        cbor.extend_from_slice(&len.to_be_bytes());
        cbor
    }

    fn make_dispatched_bytecode(
        selectors: &[(u32, &str)],
        bodies: &[(&str, Vec<u8>)],
        data_sections: &[(&str, Vec<u8>)],
    ) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_standard_dispatcher(&mut asm, selectors);
        for (label, body) in bodies {
            asm.label(label);
            asm.op(0x5b); // JUMPDEST
            asm.append_data(body);
        }
        // Halt before any appended raw data so accidental fallthrough cannot read it as code.
        asm.op(0x00);
        for (label, data) in data_sections {
            asm.label(label);
            asm.append_data(data);
        }
        asm.finish()
    }

    fn make_codecopy_revert_bytecode(selector: u32, reason: &str) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_standard_dispatcher(&mut asm, &[(selector, "body")]);
        asm.label("body");
        asm.op(0x5b);
        emit_revert_string_codecopy(&mut asm, reason, "reason_data");
        asm.op(0x00);
        asm.label("reason_data");
        asm.append_data(reason.as_bytes());
        asm.finish()
    }

    fn body_revert_mstore(reason: &str) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_revert_string_mstore(&mut asm, reason);
        asm.finish()
    }

    fn body_return_string(value: &str) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_return_string(&mut asm, value);
        asm.finish()
    }

    fn body_return_string_at(ptr: usize, value: &str) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_return_string_at(&mut asm, ptr, value);
        asm.finish()
    }

    fn body_return_bytes32(value: &str) -> Vec<u8> {
        let bytes = value.as_bytes();
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        let mut word = [0u8; 32];
        word[..bytes.len()].copy_from_slice(bytes);
        let mut asm = Asm::new();
        emit_mstore_word(&mut asm, 0x80, &word);
        asm.push_usize(32);
        asm.push_usize(0x80);
        asm.op(0xf3);
        asm.finish()
    }

    #[test]
    fn short_error_string_via_mstore_is_attributed_to_selector() {
        let code = make_dispatched_bytecode(
            &[(0x11223344, "body")],
            &[("body", body_revert_mstore("Unauthorized"))],
            &[],
        );
        let report = recover_strings(&code);
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        let entry = &reasons[0];
        assert_eq!(entry.text, "Unauthorized");
        assert_eq!(entry.byte_len, "Unauthorized".len());
        assert_eq!(entry.source, "mstore");
        assert_eq!(entry.selectors, vec!["0x11223344".to_string()]);
    }

    #[test]
    fn multi_word_error_string_via_consecutive_mstores() {
        let reason = "This revert reason is deliberately longer than thirty-two bytes to require consecutive ABI words.";
        assert!(reason.len() > 32);
        let code = make_dispatched_bytecode(
            &[(0x22334455, "body")],
            &[("body", body_revert_mstore(reason))],
            &[],
        );
        let report = recover_strings(&code);
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, reason);
        assert_eq!(reasons[0].byte_len, reason.len());
        assert_eq!(reasons[0].source, "mstore");
        assert_eq!(reasons[0].selectors, vec!["0x22334455".to_string()]);
    }

    #[test]
    fn short_error_string_via_codecopy() {
        let reason = "Codecopy short";
        let code = make_codecopy_revert_bytecode(0x33445566, reason);
        let report = recover_strings(&code);
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, reason);
        assert_eq!(reasons[0].source, "codecopy");
        assert_eq!(reasons[0].selectors, vec!["0x33445566".to_string()]);
    }

    #[test]
    fn multi_word_error_string_via_codecopy() {
        let reason = "CODECOPY supplied revert reason that crosses multiple thirty-two byte ABI data words for testing.";
        assert!(reason.len() > 64);
        let code = make_codecopy_revert_bytecode(0x44556677, reason);
        let report = recover_strings(&code);
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, reason);
        assert_eq!(reasons[0].byte_len, reason.len());
        assert_eq!(reasons[0].source, "codecopy");
        assert_eq!(reasons[0].selectors, vec!["0x44556677".to_string()]);
    }

    #[test]
    fn shared_revert_reason_is_attributed_to_both_selectors() {
        let mut asm = Asm::new();
        emit_standard_dispatcher(&mut asm, &[(0x11111111, "shared"), (0x22222222, "shared")]);
        asm.label("shared");
        asm.op(0x5b);
        emit_revert_string_mstore(&mut asm, "Shared error");
        asm.op(0x00);
        let code = asm.finish();
        let report = recover_strings(&code);
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, "Shared error");
        assert_eq!(
            reasons[0].selectors,
            vec!["0x11111111".to_string(), "0x22222222".to_string()]
        );
    }

    #[test]
    fn recovers_name_symbol_and_version_constant_returns() {
        let code = make_dispatched_bytecode(
            &[
                (u32::from_be_bytes(SELECTOR_NAME), "name_body"),
                (u32::from_be_bytes(SELECTOR_SYMBOL), "symbol_body"),
                (u32::from_be_bytes(SELECTOR_VERSION), "version_body"),
            ],
            &[
                ("name_body", body_return_string("Wrapped Ether")),
                ("symbol_body", body_return_string("WETH")),
                ("version_body", body_return_string("1")),
            ],
            &[],
        );
        let report = recover_strings(&code);
        let returns = report.entries(StringCategory::ConstantReturn);
        let by_selector = |selector: &str| {
            returns
                .iter()
                .find(|entry| entry.selectors == vec![selector.to_string()])
                .unwrap_or_else(|| panic!("missing {selector} in {returns:?}"))
        };
        assert_eq!(by_selector("0x06fdde03").text, "Wrapped Ether");
        assert_eq!(by_selector("0x95d89b41").text, "WETH");
        assert_eq!(by_selector("0x54fd4d50").text, "1");
    }

    #[test]
    fn recovers_arbitrary_constant_string_getter_offline() {
        let value = "A constant getter value longer than one memory word for offline recovery.";
        let code = make_dispatched_bytecode(
            &[(0xdeadbeef, "getter")],
            &[("getter", body_return_string(value))],
            &[],
        );
        let report = recover_strings(&code);
        let returns = report.entries(StringCategory::ConstantReturn);
        assert_eq!(returns.len(), 1, "report: {report:?}");
        assert_eq!(returns[0].text, value);
        assert_eq!(returns[0].selectors, vec!["0xdeadbeef".to_string()]);
    }

    #[test]
    fn recovers_eip712_type_string_and_erc7201_namespace_from_codecopy() {
        let eip712 =
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
        let namespace = "example.erc7201.contract.storage.namespace";
        let mut data = Vec::new();
        data.extend_from_slice(eip712.as_bytes());
        data.push(0);
        data.extend_from_slice(namespace.as_bytes());
        data.push(0);

        let mut asm = Asm::new();
        emit_standard_dispatcher(&mut asm, &[(0xaaaabbbb, "body")]);
        asm.label("body");
        asm.op(0x5b);
        asm.push_usize(data.len());
        asm.push_label("literals");
        asm.push_usize(0);
        asm.op(0x39); // CODECOPY
        asm.op(0x00);
        asm.label("literals");
        asm.append_data(&data);
        let code = asm.finish();
        let report = recover_strings(&code);
        let literals = report.entries(StringCategory::CodecopyLiteral);
        assert!(
            literals.iter().any(|entry| entry.text == eip712),
            "missing EIP-712 literal in {literals:?}"
        );
        assert!(
            literals.iter().any(|entry| entry.text == namespace),
            "missing ERC-7201 namespace in {literals:?}"
        );
        assert!(
            literals
                .iter()
                .all(|entry| entry.source == "codecopy" && !entry.selectors.is_empty())
        );
    }

    #[test]
    fn scans_printable_push_literals_and_filters_short_noise() {
        let mut asm = Asm::new();
        let mut word = [0u8; 32];
        word[..15].copy_from_slice(b"Permit2Transfer");
        asm.push_word(&word);
        asm.push_bytes(b"WETH");
        asm.push_usize(0x1234);
        asm.push_bytes(&[0xff, 0xfe, 0x01]);
        asm.op(0x00);
        let code = asm.finish();
        let report = recover_strings(&code);
        let literals = report.entries(StringCategory::PushLiteral);
        assert!(
            literals.iter().any(|entry| entry.text == "Permit2Transfer"),
            "literals: {literals:?}"
        );
        assert!(literals.iter().any(|entry| entry.text == "WETH"));
        assert!(literals.iter().all(|entry| entry.text != "1234"));
    }

    #[test]
    fn cbor_metadata_trailer_is_not_misattributed() {
        let metadata = a2_solidity_metadata(&[0x11; 34]);
        let metadata_len = metadata.len();
        let reason = "Metadata safe revert";

        let mut asm = Asm::new();
        emit_standard_dispatcher(&mut asm, &[(0x12345678, "body")]);
        asm.label("body");
        asm.op(0x5b);
        emit_revert_string_codecopy(&mut asm, reason, "reason_data");
        asm.op(0x00);
        asm.label("reason_data");
        asm.append_data(reason.as_bytes());
        let mut code = asm.finish();
        code.extend_from_slice(&metadata);
        assert!(metadata_len > 4);

        let report = recover_strings(&code);
        assert!(report.metadata_stripped, "report: {report:?}");
        assert!(report.executable_len < report.bytecode_len);
        for entries in report.categories.values() {
            for entry in entries {
                assert!(!entry.text.contains("ipfs"), "metadata leaked: {entry:?}");
                assert!(!entry.text.contains("solc"), "metadata leaked: {entry:?}");
            }
        }
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, reason);
    }

    #[test]
    fn codecopy_spanning_into_metadata_does_not_copy_metadata_bytes() {
        let metadata = a2_solidity_metadata(&[0x22; 34]);
        // Hand craft: PUSH2 <full raw len>; PUSH1 0; PUSH1 0; CODECOPY; STOP; metadata
        let prefix_len = 3 + 2 + 2 + 1 + 1;
        let full_len = prefix_len + metadata.len();
        let mut code = Vec::new();
        code.push(0x61);
        code.extend_from_slice(&(full_len as u16).to_be_bytes());
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x39, 0x00]);
        code.extend_from_slice(&metadata);
        assert_eq!(code.len(), full_len);
        let report = recover_strings(&code);
        for entries in report.categories.values() {
            for entry in entries {
                assert!(!entry.text.contains("ipfs"), "metadata leaked: {entry:?}");
                assert!(!entry.text.contains("solc"), "metadata leaked: {entry:?}");
            }
        }
    }

    #[test]
    fn invalid_utf8_payloads_are_rejected_without_panic() {
        let mut asm = Asm::new();
        let invalid_reason: &[u8] = &[0xff, 0xfe, 0x80, 0x81, 0x00, 0xff];
        emit_error_header(&mut asm, invalid_reason.len());
        let mut word = [0u8; 32];
        word[..invalid_reason.len()].copy_from_slice(invalid_reason);
        emit_mstore_word(&mut asm, 0x44, &word);
        asm.push_usize(0x64);
        asm.push_usize(0);
        asm.op(0xfd);
        let code = asm.finish();
        let report = recover_strings(&code);
        assert!(report.entries(StringCategory::RevertReason).is_empty());

        let mut return_asm = Asm::new();
        let mut offset_word = [0u8; 32];
        offset_word[31] = 0x20;
        emit_mstore_word(&mut return_asm, 0, &offset_word);
        emit_mstore_word(
            &mut return_asm,
            0x20,
            &word_from_usize(invalid_reason.len()),
        );
        emit_mstore_word(&mut return_asm, 0x40, &word);
        return_asm.push_usize(0x60);
        return_asm.push_usize(0);
        return_asm.op(0xf3);
        let report = recover_strings(&return_asm.finish());
        assert!(report.entries(StringCategory::ConstantReturn).is_empty());
    }

    #[test]
    fn malicious_u256_max_and_truncated_abi_lengths_are_safe() {
        let mut max_word = [0xffu8; 32];
        max_word[0] = 0xff;

        let mut asm = Asm::new();
        emit_error_header(&mut asm, 1);
        // Overwrite length word with u256::MAX.
        emit_mstore_word(&mut asm, 0x24, &max_word);
        asm.push_usize(0x64);
        asm.push_usize(0);
        asm.op(0xfd);
        let report = recover_strings(&asm.finish());
        assert!(report.entries(StringCategory::RevertReason).is_empty());

        // Length word claims 0x1000 bytes while REVERT size is only 0x64 bytes.
        let mut asm = Asm::new();
        emit_error_header(&mut asm, 0x1000);
        emit_mstore_word(&mut asm, 0x44, &padded_words(b"truncated")[0]);
        asm.push_usize(0x64);
        asm.push_usize(0);
        asm.op(0xfd);
        let report = recover_strings(&asm.finish());
        assert!(report.entries(StringCategory::RevertReason).is_empty());

        // RETURN with a u256::MAX length must not allocate or panic.
        let mut asm = Asm::new();
        let mut offset = [0u8; 32];
        offset[31] = 0x20;
        emit_mstore_word(&mut asm, 0, &offset);
        emit_mstore_word(&mut asm, 0x20, &max_word);
        asm.push_usize(0x60);
        asm.push_usize(0);
        asm.op(0xf3);
        let report = recover_strings(&asm.finish());
        assert!(report.entries(StringCategory::ConstantReturn).is_empty());
    }

    #[test]
    fn bare_revert_empty_and_stop_only_bytecode_are_clean() {
        let empty = recover_strings(&[]);
        assert_eq!(empty.bytecode_len, 0);
        assert_eq!(empty.executable_len, 0);
        assert_eq!(empty.categories.len(), 4);
        for entries in empty.categories.values() {
            assert!(entries.is_empty());
        }

        let bare = recover_strings(&[0x5f, 0x5f, 0xfd]); // PUSH0 PUSH0 REVERT(0, 0)
        assert!(bare.categories.values().all(|entries| entries.is_empty()));

        let stop = recover_strings(&[0x00]);
        assert!(stop.categories.values().all(|entries| entries.is_empty()));
    }

    #[test]
    fn control_characters_in_decoded_strings_are_escaped() {
        let value = "line1\nline2\tend";
        let mut asm = Asm::new();
        emit_error_header(&mut asm, value.len());
        let word = padded_words(value.as_bytes())[0];
        emit_mstore_word(&mut asm, 0x44, &word);
        asm.push_usize(0x64);
        asm.push_usize(0);
        asm.op(0xfd);
        let report = recover_strings(&asm.finish());
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, "line1\\nline2\\tend");
        assert_eq!(reasons[0].byte_len, value.len());
        assert_eq!(sanitize_control_chars("a\u{0007}b"), "a\\u0007b");
    }

    #[test]
    fn twenty_four_kib_adversarial_bytecode_is_bounded_and_deterministic() {
        let mut code = Vec::with_capacity(24 * 1024);
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        while code.len() < 24 * 1024 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let byte = (state >> 33) as u8;
            // Keep PUSH structs mostly valid but deliberately hostile.
            if byte == 0x5b {
                code.push(0x5b);
            } else if byte < 0x60 {
                code.push(byte);
            } else if byte <= 0x7f {
                let n = (byte - 0x5f) as usize;
                code.push(byte);
                for k in 0..n {
                    let b = (state.rotate_left((k as u32) % 63) >> 24) as u8;
                    code.push(b);
                }
            } else {
                code.push(byte);
            }
        }
        code.truncate(24 * 1024);

        let start = Instant::now();
        let report_a = recover_strings(&code);
        let elapsed = start.elapsed();
        let report_b = recover_strings(&code);
        assert!(
            elapsed.as_secs() < 10,
            "24 KiB adversarial analysis took {elapsed:?}"
        );
        assert_eq!(report_a, report_b);
        assert_eq!(report_json(&report_a), report_json(&report_b));
        for entries in report_a.categories.values() {
            for entry in entries {
                assert!(std::str::from_utf8(entry.text.as_bytes()).is_ok());
                assert!(!entry.text.chars().any(|c| c.is_control()));
            }
        }
    }

    #[test]
    fn json_report_is_deterministic_and_has_all_categories() {
        let code = make_dispatched_bytecode(
            &[(0x01020304, "body")],
            &[("body", body_revert_mstore("Stable JSON"))],
            &[],
        );
        let report_a = recover_strings(&code);
        let report_b = recover_strings(&code);
        let json_a = report_json(&report_a);
        let json_b = report_json(&report_b);
        assert_eq!(json_a, json_b);
        assert_eq!(report_a, report_b);
        for key in [
            "RevertReason",
            "ConstantReturn",
            "CodecopyLiteral",
            "PushLiteral",
        ] {
            assert!(json_a.contains(key), "missing category {key} in {json_a}");
        }
        let roundtrip: StringRecoveryReport =
            serde_json::from_str(&json_a).expect("roundtrip report JSON");
        assert_eq!(roundtrip, report_a);
    }

    #[test]
    fn error_string_supports_all_selector_layouts_and_free_memory_pointer() {
        for layout in [ErrorLayout::Push32, ErrorLayout::Shl224] {
            for ptr in [0usize, 0x80usize] {
                let reason = "Selector layout reason";
                let mut asm = Asm::new();
                emit_revert_string_mstore_at(&mut asm, layout, ptr, reason);
                let report = recover_strings(&asm.finish());
                let reasons = report.entries(StringCategory::RevertReason);
                assert_eq!(
                    reasons.len(),
                    1,
                    "layout={layout:?} ptr={ptr:#x} report={report:?}"
                );
                assert_eq!(reasons[0].text, reason);
                assert_eq!(reasons[0].offset, Some(ptr));
            }
        }

        let reason = "Mstore minus twenty eight selector layout";
        let mut asm = Asm::new();
        emit_revert_string_mstore_at(&mut asm, ErrorLayout::MstoreMinus28, 0x80, reason);
        let report = recover_strings(&asm.finish());
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, reason);
        assert_eq!(reasons[0].offset, Some(0x80));

        // Solidity legacy resolves its revert buffer through `MLOAD(0x40)`.
        let reason = "Solidity legacy free memory pointer revert";
        for with_prologue in [false, true] {
            let mut asm = Asm::new();
            if with_prologue {
                asm.push_usize(0x80);
                asm.push_usize(0x40);
                asm.op(0x52); // MSTORE(0x40, 0x80)
            }
            emit_error_header_at(&mut asm, ErrorLayout::Shl224, 0x80, reason.len());
            let words = padded_words(reason.as_bytes());
            for (i, word) in words.iter().enumerate() {
                emit_mstore_word(&mut asm, 0x80 + 68 + i * 32, word);
            }
            let total = 68 + words.len() * 32;
            asm.push_usize(total);
            asm.push_usize(0x40);
            asm.op(0x51); // MLOAD(0x40)
            asm.op(0xfd);
            let report = recover_strings(&asm.finish());
            let reasons = report.entries(StringCategory::RevertReason);
            assert_eq!(
                reasons.len(),
                1,
                "prologue={with_prologue} report={report:?}"
            );
            assert_eq!(reasons[0].text, reason);
            assert_eq!(reasons[0].offset, Some(0x80));
        }
    }

    #[test]
    fn empty_error_string_is_recovered_with_zero_length() {
        let mut asm = Asm::new();
        emit_error_header(&mut asm, 0);
        asm.push_usize(0x44);
        asm.push_usize(0);
        asm.op(0xfd);
        let report = recover_strings(&asm.finish());
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, "");
        assert_eq!(reasons[0].byte_len, 0);
        assert_eq!(reasons[0].offset, Some(0));
    }

    #[test]
    fn legacy_bytes32_name_and_symbol_returns_are_decoded() {
        for symbol in ["MKR", "DAI"] {
            let code = make_dispatched_bytecode(
                &[
                    (u32::from_be_bytes(SELECTOR_NAME), "name_body"),
                    (u32::from_be_bytes(SELECTOR_SYMBOL), "symbol_body"),
                    (0xdeadbeef, "dynamic_body"),
                ],
                &[
                    ("name_body", body_return_bytes32("Maker")),
                    ("symbol_body", body_return_bytes32(symbol)),
                    ("dynamic_body", body_return_string("Dynamic string return")),
                ],
                &[],
            );
            let report = recover_strings(&code);
            let returns = report.entries(StringCategory::ConstantReturn);
            let by_selector = |selector: &str| {
                returns
                    .iter()
                    .find(|entry| entry.selectors == vec![selector.to_string()])
                    .unwrap_or_else(|| panic!("missing {selector} in {returns:?}"))
            };
            let name = by_selector("0x06fdde03");
            assert_eq!(name.text, "Maker");
            assert_eq!(name.byte_len, "Maker".len());
            let sym = by_selector("0x95d89b41");
            assert_eq!(sym.text, symbol);
            assert_eq!(sym.byte_len, symbol.len());
            assert_eq!(by_selector("0xdeadbeef").text, "Dynamic string return");
        }
    }

    #[test]
    fn overlapping_mstore_before_revert_uses_latest_write() {
        let stale = "Stale reason that should be overwritten";
        let fresh = "Latest reason wins";
        let mut asm = Asm::new();
        emit_error_header(&mut asm, stale.len());
        let stale_words = padded_words(stale.as_bytes());
        for (i, word) in stale_words.iter().enumerate() {
            emit_mstore_word(&mut asm, 0x44 + i * 32, word);
        }
        emit_mstore_word(&mut asm, 0x24, &word_from_usize(fresh.len()));
        let fresh_words = padded_words(fresh.as_bytes());
        for (i, word) in fresh_words.iter().enumerate() {
            emit_mstore_word(&mut asm, 0x44 + i * 32, word);
        }
        let total = 0x44 + stale_words.len() * 32;
        asm.push_usize(total);
        asm.push_usize(0);
        asm.op(0xfd);
        let report = recover_strings(&asm.finish());
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, fresh);
        assert_eq!(reasons[0].byte_len, fresh.len());
    }

    #[test]
    fn constant_returns_at_free_memory_pointer_and_via_codecopy_are_decoded() {
        let long_value = "A multi-word constant return stored at the free memory pointer with enough bytes to span more than one ABI word.";
        assert!(long_value.len() > 64);
        for value in ["WETH", long_value] {
            let code = make_dispatched_bytecode(
                &[(0xfeedface, "body")],
                &[("body", body_return_string_at(0x80, value))],
                &[],
            );
            let report = recover_strings(&code);
            let returns = report.entries(StringCategory::ConstantReturn);
            assert_eq!(returns.len(), 1, "report: {report:?}");
            assert_eq!(returns[0].text, value);
            assert_eq!(returns[0].offset, Some(0x80));
            assert_eq!(returns[0].selectors, vec!["0xfeedface".to_string()]);
        }

        let payload = abi_string_payload(long_value);
        let mut asm = Asm::new();
        emit_standard_dispatcher(&mut asm, &[(0xcafebabe, "body")]);
        asm.label("body");
        asm.op(0x5b);
        asm.push_usize(payload.len());
        asm.push_label("return_data");
        asm.push_usize(0x80);
        asm.op(0x39); // CODECOPY
        asm.push_usize(payload.len());
        asm.push_usize(0x80);
        asm.op(0xf3); // RETURN
        asm.op(0x00);
        asm.label("return_data");
        asm.append_data(&payload);
        let report = recover_strings(&asm.finish());
        let returns = report.entries(StringCategory::ConstantReturn);
        assert_eq!(returns.len(), 1, "report: {report:?}");
        assert_eq!(returns[0].text, long_value);
        assert_eq!(returns[0].source, "codecopy");
        assert_eq!(returns[0].offset, Some(0x80));
        assert_eq!(returns[0].selectors, vec!["0xcafebabe".to_string()]);
    }

    #[test]
    fn vyper_and_bzzr_metadata_trailers_are_excluded() {
        let vyper_meta = vyper_map_metadata([0, 3, 10]);
        let mut asm = Asm::new();
        emit_standard_dispatcher(&mut asm, &[(0x1234abcd, "body")]);
        asm.label("body");
        asm.op(0x5b);
        emit_revert_string_codecopy(&mut asm, "Revert reason before trailer", "reason_data");
        asm.op(0x00);
        asm.label("reason_data");
        asm.append_data(b"Revert reason before trailer");
        let mut code = asm.finish();
        code.extend_from_slice(&vyper_meta);
        let report = recover_strings(&code);
        assert!(report.metadata_stripped, "report: {report:?}");
        assert!(report.executable_len < report.bytecode_len);
        for entries in report.categories.values() {
            for entry in entries {
                assert!(
                    !entry.text.to_ascii_lowercase().contains("vyper"),
                    "metadata leaked: {entry:?}"
                );
            }
        }
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, "Revert reason before trailer");

        let bzzr_meta = a2_solidity_bzzr_metadata(&[0x33; 32]);
        let mut asm = Asm::new();
        emit_standard_dispatcher(&mut asm, &[(0x4321dcba, "body")]);
        asm.label("body");
        asm.op(0x5b);
        emit_revert_string_codecopy(
            &mut asm,
            "Revert reason before digest trailer",
            "reason_data",
        );
        asm.op(0x00);
        asm.label("reason_data");
        asm.append_data(b"Revert reason before digest trailer");
        let mut code = asm.finish();
        code.extend_from_slice(&bzzr_meta);
        let report = recover_strings(&code);
        assert!(report.metadata_stripped, "report: {report:?}");
        for entries in report.categories.values() {
            for entry in entries {
                let lower = entry.text.to_ascii_lowercase();
                assert!(!lower.contains("bzzr"), "metadata leaked: {entry:?}");
                assert!(!lower.contains("solc"), "metadata leaked: {entry:?}");
            }
        }

        // CODECOPY spanning the entire trailer must still clamp at executable length.
        for metadata in [
            vyper_map_metadata([0, 3, 10]),
            a2_solidity_bzzr_metadata(&[0x44; 32]),
        ] {
            let prefix_len = 9usize;
            let full_len = prefix_len + metadata.len();
            let mut cross = Vec::new();
            cross.push(0x61);
            cross.extend_from_slice(&(full_len as u16).to_be_bytes());
            cross.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x39, 0x00]);
            cross.extend_from_slice(&metadata);
            assert_eq!(cross.len(), full_len);
            let report = recover_strings(&cross);
            assert!(report.metadata_stripped, "report: {report:?}");
            for entries in report.categories.values() {
                for entry in entries {
                    let lower = entry.text.to_ascii_lowercase();
                    assert!(!lower.contains("vyper"), "metadata leaked: {entry:?}");
                    assert!(!lower.contains("bzzr"), "metadata leaked: {entry:?}");
                    assert!(!lower.contains("solc"), "metadata leaked: {entry:?}");
                }
            }
        }
    }

    #[test]
    fn twenty_four_kib_bytecode_with_five_hundred_strings_is_bounded() {
        let mut code = Vec::with_capacity(24 * 1024);
        for i in 0..500u32 {
            let label = format!("RecoveryString{i:04}");
            let bytes = label.as_bytes();
            assert!(bytes.len() <= 32);
            let mut word = [0u8; 32];
            word[..bytes.len()].copy_from_slice(bytes);
            code.push(0x7f);
            code.extend_from_slice(&word);
        }
        code.push(0x00);
        code.resize(24 * 1024, 0x00);
        assert_eq!(code.len(), 24 * 1024);

        let start = Instant::now();
        let report_a = recover_strings(&code);
        let elapsed = start.elapsed();
        let report_b = recover_strings(&code);
        assert!(elapsed.as_secs() < 10, "analysis took {elapsed:?}");
        assert_eq!(report_a, report_b);
        assert_eq!(report_json(&report_a), report_json(&report_b));
        let literals = report_a.entries(StringCategory::PushLiteral);
        assert_eq!(literals.len(), 500);
        let mut distinct = BTreeSet::new();
        for entry in literals {
            assert!(entry.text.starts_with("RecoveryString"));
            assert!(distinct.insert(entry.text.as_str()));
        }
        assert_eq!(distinct.len(), 500);
    }

    #[test]
    fn bidi_controls_are_escaped_and_offset_length_overflow_is_safe() {
        assert_eq!(
            sanitize_control_chars("safe\u{202e}text"),
            "safe\\u202etext"
        );
        assert_eq!(
            sanitize_control_chars("a\u{2066}b\u{200f}c\u{feff}d"),
            "a\\u2066b\\u200fc\\ufeffd"
        );

        let bidi = "safe\u{202e}text";
        let mut asm = Asm::new();
        emit_error_header(&mut asm, bidi.len());
        let words = padded_words(bidi.as_bytes());
        for (i, word) in words.iter().enumerate() {
            emit_mstore_word(&mut asm, 0x44 + i * 32, word);
        }
        asm.push_usize(0x44 + words.len() * 32);
        asm.push_usize(0);
        asm.op(0xfd);
        let report = recover_strings(&asm.finish());
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, "safe\\u202etext");
        assert_eq!(reasons[0].byte_len, bidi.len());
        assert!(!reasons[0].text.contains('\u{202e}'));

        let unicode = "Rates €5 α-test";
        let mut asm = Asm::new();
        emit_revert_string_mstore(&mut asm, unicode);
        let report = recover_strings(&asm.finish());
        let reasons = report.entries(StringCategory::RevertReason);
        assert_eq!(reasons.len(), 1, "report: {report:?}");
        assert_eq!(reasons[0].text, unicode);

        // `offset + size` must not wrap for REVERT or RETURN.
        for op in [0xfd, 0xf3] {
            let mut asm = Asm::new();
            asm.push_usize(0x20);
            asm.push_word(&word_from_usize(usize::MAX - 8));
            asm.op(op);
            let report = recover_strings(&asm.finish());
            assert!(report.categories.values().all(|entries| entries.is_empty()));
        }

        // A length word near `usize::MAX` is rejected before any slicing/allocation.
        let mut huge_len_word = [0u8; 32];
        huge_len_word[24..].copy_from_slice(&(usize::MAX as u64).to_be_bytes());
        let mut asm = Asm::new();
        emit_error_header(&mut asm, 0);
        emit_mstore_word(&mut asm, 0x24, &huge_len_word);
        asm.push_usize(0x44);
        asm.push_usize(0);
        asm.op(0xfd);
        let report = recover_strings(&asm.finish());
        assert!(report.entries(StringCategory::RevertReason).is_empty());
    }
}
