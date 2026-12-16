//! Stage-3 research prototype: EVM linear-memory architecture classifier,
//! region partitioner, alias oracle, buffer-purpose recovery, and memory-safety audit.
//!
//! This module is intentionally standalone and only exercises public `evm-re` APIs.
//! It is deterministic, bounded on adversarial input, and never panics on malformed bytecode.

use evm_re::disasm::{Instruction, disassemble};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_HEAP_ALLOCATIONS: usize = 1024;
const MAX_MEMORY_STORES: usize = 1024;
const MAX_BUFFERS: usize = 1024;
const MAX_FINDINGS: usize = 256;
const MAX_FORWARDINGS: usize = 1024;
const MAX_PENDING_EVENTS: usize = 256;
const MAX_STACK: usize = 128;

/// Recognized EVM linear-memory architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryArchitecture {
    /// Solidity-style `MSTORE(0x40, 0x80)` init plus `MLOAD`/`MSTORE` free-memory allocator.
    SolidityFreeMemPtr,
    /// Fixed static memory offsets without a `0x40` free-memory allocator.
    VyperStaticFrame,
    /// Only `[0x00..0x40)` scratch memory is used.
    YulScratchOnly,
}

/// Partition of linear memory into named regions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemRegion {
    Scratch {
        offset: u64,
    },
    FreeMemPtrSlot,
    ZeroSlot,
    HeapObject {
        alloc_id: u64,
        offset: u64,
        symbolic_offset: bool,
        /// Known allocation size in bytes, when provably bounded.
        size: Option<u64>,
    },
    StaticOffset {
        offset: u64,
    },
    Unknown,
}

impl MemRegion {
    /// Human-readable region label used in reports and forwarding records.
    pub fn describe(&self) -> String {
        match self {
            Self::Scratch { offset } => format!("scratch+0x{offset:x}"),
            Self::FreeMemPtrSlot => "free_mem_ptr".to_string(),
            Self::ZeroSlot => "zero_slot".to_string(),
            Self::HeapObject {
                alloc_id,
                offset,
                symbolic_offset,
                ..
            } => {
                if *symbolic_offset {
                    format!("heap_alloc_{alloc_id}+symbolic")
                } else {
                    format!("heap_alloc_{alloc_id}+0x{offset:x}")
                }
            }
            Self::StaticOffset { offset } => format!("static+0x{offset:x}"),
            Self::Unknown => "unknown".to_string(),
        }
    }

    fn buffer_key(&self) -> Option<String> {
        match self {
            Self::Scratch { .. } => Some("scratch".to_string()),
            Self::HeapObject { alloc_id, .. } => Some(format!("heap_alloc_{alloc_id}")),
            Self::StaticOffset { offset } => Some(format!("static_0x{offset:x}")),
            Self::FreeMemPtrSlot => Some("free_mem_ptr".to_string()),
            Self::ZeroSlot => Some("zero_slot".to_string()),
            Self::Unknown => None,
        }
    }
}

/// A memory access pair `(region, width)` for alias analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemAccess {
    pub region: MemRegion,
    /// Access width in bytes; `0` means unknown/symbolic width.
    pub width: u64,
}

/// Sound alias analysis result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasResult {
    MustAlias,
    NoAlias,
    MayAlias,
}

/// Sound alias oracle over `(MemRegion, width)` accesses.
pub struct AliasOracle;

impl AliasOracle {
    pub fn compare(a: &MemAccess, b: &MemAccess) -> AliasResult {
        use MemRegion::{HeapObject, Unknown};

        if matches!(a.region, Unknown) || matches!(b.region, Unknown) {
            return AliasResult::MayAlias;
        }

        match (&a.region, &b.region) {
            (
                HeapObject {
                    alloc_id: ia,
                    offset: oa,
                    symbolic_offset: sa,
                    size: size_a,
                },
                HeapObject {
                    alloc_id: ib,
                    offset: ob,
                    symbolic_offset: sb,
                    size: size_b,
                },
            ) => {
                if ia == ib {
                    if *sa || *sb {
                        return AliasResult::MayAlias;
                    }
                    let (Some(ra), Some(rb)) =
                        (checked_range(*oa, a.width), checked_range(*ob, b.width))
                    else {
                        return AliasResult::MayAlias;
                    };
                    if *oa == *ob && a.width == b.width && a.width > 0 {
                        return AliasResult::MustAlias;
                    }
                    if ranges_disjoint(ra, rb) {
                        AliasResult::NoAlias
                    } else {
                        AliasResult::MayAlias
                    }
                } else {
                    if *sa || *sb {
                        return AliasResult::MayAlias;
                    }
                    if a.width == 0 || b.width == 0 {
                        return AliasResult::MayAlias;
                    }
                    let (Some(ra), Some(rb)) =
                        (checked_range(*oa, a.width), checked_range(*ob, b.width))
                    else {
                        return AliasResult::MayAlias;
                    };
                    // Distinct heap allocations are only provably disjoint when
                    // both accesses are provably contained within their own
                    // known allocation bounds; an out-of-bounds access past an
                    // allocation could reach a neighbouring allocation.
                    let (Some(size_a), Some(size_b)) = (size_a, size_b) else {
                        return AliasResult::MayAlias;
                    };
                    if ra.1 <= *size_a && rb.1 <= *size_b {
                        AliasResult::NoAlias
                    } else {
                        AliasResult::MayAlias
                    }
                }
            }
            (
                HeapObject {
                    symbolic_offset, ..
                },
                _,
            ) => compare_heap_fixed(*symbolic_offset, &b.region, b.width),
            (
                _,
                HeapObject {
                    symbolic_offset, ..
                },
            ) => compare_heap_fixed(*symbolic_offset, &a.region, a.width),
            _ => compare_fixed(&a.region, a.width, &b.region, b.width),
        }
    }
}

fn compare_heap_fixed(symbolic_offset: bool, other: &MemRegion, other_width: u64) -> AliasResult {
    if symbolic_offset {
        return AliasResult::MayAlias;
    }
    let Some(range) = fixed_range(other, other_width) else {
        return AliasResult::MayAlias;
    };
    // Heap allocations are only created after the Solidity allocator is
    // initialized with a base >= 0x80, so fixed regions entirely below 0x80
    // cannot overlap a heap access.
    if range.1 <= 0x80 {
        AliasResult::NoAlias
    } else {
        AliasResult::MayAlias
    }
}

fn compare_fixed(ra: &MemRegion, wa: u64, rb: &MemRegion, wb: u64) -> AliasResult {
    let (Some(a), Some(b)) = (fixed_range(ra, wa), fixed_range(rb, wb)) else {
        return AliasResult::MayAlias;
    };
    if same_region_offset(ra, rb) && wa == wb && wa > 0 {
        return AliasResult::MustAlias;
    }
    if ranges_disjoint(a, b) {
        AliasResult::NoAlias
    } else {
        AliasResult::MayAlias
    }
}

fn same_region_offset(a: &MemRegion, b: &MemRegion) -> bool {
    match (a, b) {
        (MemRegion::Scratch { offset: oa }, MemRegion::Scratch { offset: ob }) => oa == ob,
        (MemRegion::StaticOffset { offset: oa }, MemRegion::StaticOffset { offset: ob }) => {
            oa == ob
        }
        (MemRegion::FreeMemPtrSlot, MemRegion::FreeMemPtrSlot) => true,
        (MemRegion::ZeroSlot, MemRegion::ZeroSlot) => true,
        (
            MemRegion::HeapObject {
                alloc_id: ia,
                offset: oa,
                symbolic_offset: sa,
                ..
            },
            MemRegion::HeapObject {
                alloc_id: ib,
                offset: ob,
                symbolic_offset: sb,
                ..
            },
        ) => ia == ib && oa == ob && !*sa && !*sb,
        _ => false,
    }
}

fn fixed_range(region: &MemRegion, width: u64) -> Option<(u64, u64)> {
    match region {
        MemRegion::Scratch { offset } => checked_range(*offset, width),
        MemRegion::FreeMemPtrSlot => checked_range(0x40, width),
        MemRegion::ZeroSlot => checked_range(0x60, width),
        MemRegion::StaticOffset { offset } => checked_range(*offset, width),
        MemRegion::HeapObject { .. } | MemRegion::Unknown => None,
    }
}

fn checked_range(start: u64, width: u64) -> Option<(u64, u64)> {
    if width == 0 {
        return None;
    }
    start.checked_add(width).map(|end| (start, end))
}

fn ranges_disjoint(a: (u64, u64), b: (u64, u64)) -> bool {
    a.1 <= b.0 || b.1 <= a.0
}

fn overlaps_zero_slot(region: &MemRegion, width: u64) -> bool {
    if matches!(region, MemRegion::ZeroSlot) {
        return true;
    }
    let Some((start, end)) = fixed_range(region, width) else {
        return false;
    };
    start < 0x80 && 0x60 < end
}

/// Buffer purpose recovered from how memory is consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BufferPurpose {
    MappingKey,
    OutboundCalldata,
    AbiReturn,
    RevertPayload,
    EventData,
    LocalStruct,
}

/// Severity of safety findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Safe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    ZeroSlotCorruption,
    DirtyScratchLeak,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyFinding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub pc: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasStats {
    pub must_alias: usize,
    pub no_alias: usize,
    pub may_alias: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeapAllocationInfo {
    pub alloc_id: u64,
    pub alloc_pc: usize,
    pub bump_pc: Option<usize>,
    pub size: Option<u64>,
    pub access_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferSummary {
    pub region: String,
    pub purpose: BufferPurpose,
    pub write_count: usize,
    pub consumers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadForwarding {
    pub load_pc: usize,
    pub store_pc: usize,
    pub region: String,
    pub width: u64,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryLayoutReport {
    pub architecture: MemoryArchitecture,
    pub heap_allocations: Vec<HeapAllocationInfo>,
    pub alias_stats: AliasStats,
    pub buffers: Vec<BufferSummary>,
    pub safety_findings: Vec<SafetyFinding>,
    pub load_forwardings: Vec<LoadForwarding>,
    pub memory_access_count: usize,
    pub instruction_count: usize,
    pub zero_slot_severity: Severity,
}

/// Analyze runtime bytecode and produce a deterministic memory-layout report.
pub fn analyze_memory_layout(code: &[u8]) -> MemoryLayoutReport {
    let insns = disassemble(code);
    let mut analyzer = Analyzer::new();
    for insn in &insns {
        if insn.opcode.byte == 0x5b {
            // JUMPDEST starts a new basic block; drop straight-line stack context.
            analyzer.stack.clear();
        }
        analyzer.step(insn);
        if insn.opcode.is_terminator {
            analyzer.stack.clear();
        }
    }
    analyzer.finish(insns.len())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SymVal {
    Const(u64),
    BigConst {
        is_zero: bool,
        hex: String,
    },
    HeapPtr {
        alloc_id: u64,
        offset: u64,
        symbolic_offset: bool,
    },
    Unknown(String),
}

impl SymVal {
    fn as_const(&self) -> Option<u64> {
        match self {
            Self::Const(v) => Some(*v),
            _ => None,
        }
    }

    fn provably_zero(&self) -> bool {
        matches!(self, Self::Const(0)) || matches!(self, Self::BigConst { is_zero: true, .. })
    }

    fn render(&self) -> String {
        match self {
            Self::Const(v) => format!("0x{v:x}"),
            Self::BigConst { hex, .. } => hex.clone(),
            Self::HeapPtr {
                alloc_id,
                offset,
                symbolic_offset,
            } => {
                if *symbolic_offset {
                    format!("heap_alloc_{alloc_id}+symbolic")
                } else {
                    format!("heap_alloc_{alloc_id}+0x{offset:x}")
                }
            }
            Self::Unknown(name) => format!("unknown({name})"),
        }
    }

    fn to_region(&self, heap_size: Option<u64>) -> MemRegion {
        match self {
            Self::HeapPtr {
                alloc_id,
                offset,
                symbolic_offset,
            } => MemRegion::HeapObject {
                alloc_id: *alloc_id,
                offset: *offset,
                symbolic_offset: *symbolic_offset,
                size: if *symbolic_offset { None } else { heap_size },
            },
            Self::Const(v) => {
                let v = *v;
                if v < 0x40 {
                    MemRegion::Scratch { offset: v }
                } else if v == 0x40 {
                    MemRegion::FreeMemPtrSlot
                } else if v == 0x60 {
                    MemRegion::ZeroSlot
                } else {
                    MemRegion::StaticOffset { offset: v }
                }
            }
            Self::BigConst { .. } | Self::Unknown(_) => MemRegion::Unknown,
        }
    }
}

fn push_value(insn: &Instruction) -> SymVal {
    if insn.opcode.byte == 0x5f {
        return SymVal::Const(0);
    }
    if let Some(v) = insn.imm_as_u64() {
        return SymVal::Const(v);
    }
    if insn.immediate.iter().all(|&b| b == 0) {
        SymVal::Const(0)
    } else {
        SymVal::BigConst {
            is_zero: false,
            hex: format!("0x{}", hex::encode(&insn.immediate)),
        }
    }
}

fn eval_arith(op: u8, a: SymVal, b: SymVal) -> SymVal {
    match op {
        0x01 => match (a, b) {
            (SymVal::Const(x), SymVal::Const(y)) => match x.checked_add(y) {
                Some(v) => SymVal::Const(v),
                None => SymVal::Unknown("add_overflow".to_string()),
            },
            (
                SymVal::HeapPtr {
                    alloc_id,
                    offset,
                    symbolic_offset,
                },
                SymVal::Const(y),
            )
            | (
                SymVal::Const(y),
                SymVal::HeapPtr {
                    alloc_id,
                    offset,
                    symbolic_offset,
                },
            ) => {
                if symbolic_offset {
                    SymVal::HeapPtr {
                        alloc_id,
                        offset,
                        symbolic_offset: true,
                    }
                } else if let Some(new_offset) = offset.checked_add(y) {
                    SymVal::HeapPtr {
                        alloc_id,
                        offset: new_offset,
                        symbolic_offset: false,
                    }
                } else {
                    SymVal::HeapPtr {
                        alloc_id,
                        offset,
                        symbolic_offset: true,
                    }
                }
            }
            (
                SymVal::HeapPtr {
                    alloc_id, offset, ..
                },
                _,
            )
            | (
                _,
                SymVal::HeapPtr {
                    alloc_id, offset, ..
                },
            ) => SymVal::HeapPtr {
                alloc_id,
                offset,
                symbolic_offset: true,
            },
            _ => SymVal::Unknown("add".to_string()),
        },
        0x03 => match (a, b) {
            (SymVal::Const(x), SymVal::Const(y)) => match x.checked_sub(y) {
                Some(v) => SymVal::Const(v),
                None => SymVal::Unknown("sub_underflow".to_string()),
            },
            (
                SymVal::HeapPtr {
                    alloc_id,
                    offset,
                    symbolic_offset: false,
                },
                SymVal::Const(y),
            ) => match offset.checked_sub(y) {
                Some(new_offset) => SymVal::HeapPtr {
                    alloc_id,
                    offset: new_offset,
                    symbolic_offset: false,
                },
                None => SymVal::HeapPtr {
                    alloc_id,
                    offset,
                    symbolic_offset: true,
                },
            },
            (
                SymVal::HeapPtr {
                    alloc_id, offset, ..
                },
                _,
            ) => SymVal::HeapPtr {
                alloc_id,
                offset,
                symbolic_offset: true,
            },
            _ => SymVal::Unknown("sub".to_string()),
        },
        0x02 => match (a, b) {
            (SymVal::Const(x), SymVal::Const(y)) => match x.checked_mul(y) {
                Some(v) => SymVal::Const(v),
                None => SymVal::Unknown("mul_overflow".to_string()),
            },
            _ => SymVal::Unknown("mul".to_string()),
        },
        _ => SymVal::Unknown("arith".to_string()),
    }
}

#[derive(Debug, Clone)]
struct StoredValue {
    pc: usize,
    region: MemRegion,
    width: u64,
    value: SymVal,
    direct: bool,
}

#[derive(Debug, Clone)]
struct AllocRecord {
    id: u64,
    alloc_pc: usize,
    bump_pc: Option<usize>,
    size: Option<u64>,
    bumped: bool,
    writes_since_alloc: usize,
    leak_reported: bool,
    access_count: usize,
}

#[derive(Debug, Clone)]
struct BufferRecord {
    region: String,
    writes: usize,
    consumers: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct PendingDirty {
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, Copy)]
struct PendingZero {
    pc: usize,
    value_zero: bool,
}

struct Analyzer {
    stack: Vec<SymVal>,
    allocations: BTreeMap<u64, AllocRecord>,
    current_alloc_id: Option<u64>,
    next_alloc_id: u64,
    saw_free_ptr_init: bool,
    saw_free_ptr_read: bool,
    saw_free_ptr_bump: bool,
    /// True only while the free-memory pointer is provably based at >= 0x80.
    heap_base_safe: bool,
    /// False once the bump allocator layout can no longer be trusted for
    /// cross-allocation NoAlias proofs (e.g. stale/unknown free-ptr writes).
    heap_sizes_exact: bool,
    static_accesses: usize,
    memory_access_count: usize,
    stores: Vec<StoredValue>,
    buffers: BTreeMap<String, BufferRecord>,
    alias_stats: AliasStats,
    load_forwardings: Vec<LoadForwarding>,
    pending_zeros: Vec<PendingZero>,
    pending_dirty: Vec<PendingDirty>,
    pending_static_past_write: Option<usize>,
}

impl Analyzer {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            allocations: BTreeMap::new(),
            current_alloc_id: None,
            next_alloc_id: 0,
            saw_free_ptr_init: false,
            saw_free_ptr_read: false,
            saw_free_ptr_bump: false,
            heap_base_safe: false,
            heap_sizes_exact: true,
            static_accesses: 0,
            memory_access_count: 0,
            stores: Vec::new(),
            buffers: BTreeMap::new(),
            alias_stats: AliasStats::default(),
            load_forwardings: Vec::new(),
            pending_zeros: Vec::new(),
            pending_dirty: Vec::new(),
            pending_static_past_write: None,
        }
    }

    fn region_of(&self, value: &SymVal) -> MemRegion {
        match value {
            SymVal::HeapPtr {
                alloc_id,
                symbolic_offset,
                ..
            } => {
                let size = if self.heap_sizes_exact && !*symbolic_offset {
                    self.allocations.get(alloc_id).and_then(|alloc| alloc.size)
                } else {
                    None
                };
                value.to_region(size)
            }
            _ => value.to_region(None),
        }
    }

    fn pop(&mut self) -> SymVal {
        self.stack
            .pop()
            .unwrap_or_else(|| SymVal::Unknown("underflow".to_string()))
    }

    fn push(&mut self, value: SymVal) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(value);
    }

    fn record_access(&mut self) {
        self.memory_access_count = self.memory_access_count.saturating_add(1);
    }

    fn record_alias(&mut self, result: AliasResult) {
        match result {
            AliasResult::MustAlias => {
                self.alias_stats.must_alias = self.alias_stats.must_alias.saturating_add(1);
            }
            AliasResult::NoAlias => {
                self.alias_stats.no_alias = self.alias_stats.no_alias.saturating_add(1);
            }
            AliasResult::MayAlias => {
                self.alias_stats.may_alias = self.alias_stats.may_alias.saturating_add(1);
            }
        }
    }

    fn push_dirty(&mut self, pc: usize, detail: String) {
        if self.pending_dirty.len() < MAX_PENDING_EVENTS {
            self.pending_dirty.push(PendingDirty { pc, detail });
        }
    }

    fn push_zero_event(&mut self, pc: usize, value_zero: bool) {
        if self.pending_zeros.len() < MAX_PENDING_EVENTS {
            self.pending_zeros.push(PendingZero { pc, value_zero });
        }
    }

    fn record_buffer_write(&mut self, region: &MemRegion) {
        let Some(key) = region.buffer_key() else {
            return;
        };
        if !self.buffers.contains_key(&key) && self.buffers.len() >= MAX_BUFFERS {
            return;
        }
        let entry = self
            .buffers
            .entry(key.clone())
            .or_insert_with(|| BufferRecord {
                region: key,
                writes: 0,
                consumers: BTreeSet::new(),
            });
        entry.writes = entry.writes.saturating_add(1);
    }

    fn record_consumer(&mut self, region: &MemRegion, consumer: &str, _width: u64) {
        let Some(key) = region.buffer_key() else {
            return;
        };
        if !self.buffers.contains_key(&key) && self.buffers.len() >= MAX_BUFFERS {
            return;
        }
        let entry = self
            .buffers
            .entry(key.clone())
            .or_insert_with(|| BufferRecord {
                region: key,
                writes: 0,
                consumers: BTreeSet::new(),
            });
        entry.consumers.insert(consumer.to_string());
    }

    fn step(&mut self, insn: &Instruction) {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => self.push(SymVal::Const(0)),
            0x60..=0x7f => self.push(push_value(insn)),
            0x80..=0x8f => {
                let depth = usize::from(byte - 0x80);
                let value = if self.stack.len() > depth {
                    self.stack[self.stack.len() - 1 - depth].clone()
                } else {
                    SymVal::Unknown("dup".to_string())
                };
                self.push(value);
            }
            0x90..=0x9f => {
                let depth = usize::from(byte - 0x90) + 1;
                let len = self.stack.len();
                if len > depth {
                    self.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = self.pop();
            }
            0x01..=0x03 => {
                let a = self.pop();
                let b = self.pop();
                self.push(eval_arith(byte, a, b));
            }
            0x51 => {
                // MLOAD(offset)
                let offset = self.pop();
                let value = self.handle_mload(insn.pc, &offset);
                self.push(value);
            }
            0x52 => {
                // MSTORE(offset, value)
                let offset = self.pop();
                let value = self.pop();
                self.handle_store(insn.pc, &offset, 32, value, true);
            }
            0x53 => {
                // MSTORE8(offset, value)
                let offset = self.pop();
                let value = self.pop();
                self.handle_store(insn.pc, &offset, 1, value, true);
            }
            0x20 => {
                // KECCAK256(offset, size)
                let offset = self.pop();
                let size = self.pop();
                let width = size.as_const().unwrap_or(0);
                let region = self.region_of(&offset);
                self.record_access();
                self.record_consumer(&region, "keccak256", width);
                self.push(SymVal::Unknown("keccak256".to_string()));
            }
            0x37 | 0x39 | 0x3e => {
                // CALLDATACOPY / CODECOPY / RETURNDATACOPY(destOffset, offset, size)
                let dest = self.pop();
                let _src = self.pop();
                let size = self.pop();
                if size.as_const() != Some(0) {
                    let label = match byte {
                        0x37 => "calldatacopy",
                        0x39 => "codecopy",
                        _ => "returndatacopy",
                    };
                    let width = size.as_const().unwrap_or(0);
                    self.handle_bulk_write(insn.pc, &dest, width, label);
                }
            }
            0x3c => {
                // EXTCODECOPY(address, destOffset, offset, size)
                let _addr = self.pop();
                let dest = self.pop();
                let _src = self.pop();
                let size = self.pop();
                if size.as_const() != Some(0) {
                    let width = size.as_const().unwrap_or(0);
                    self.handle_bulk_write(insn.pc, &dest, width, "extcodecopy");
                }
            }
            0x5e => {
                // MCOPY(destOffset, offset, size)
                let dest = self.pop();
                let _src = self.pop();
                let size = self.pop();
                if size.as_const() != Some(0) {
                    let width = size.as_const().unwrap_or(0);
                    self.handle_bulk_write(insn.pc, &dest, width, "mcopy");
                }
            }
            0xa0..=0xa4 => {
                // LOGn(offset, size, topics...)
                let offset = self.pop();
                let size = self.pop();
                let topic_count = usize::from(byte - 0xa0);
                for _ in 0..topic_count {
                    let _ = self.pop();
                }
                let region = self.region_of(&offset);
                let width = size.as_const().unwrap_or(0);
                self.record_access();
                self.record_consumer(&region, &format!("log{topic_count}"), width);
            }
            0xf1 | 0xf2 => {
                // CALL / CALLCODE(gas, addr, value, argsOffset, argsSize, retOffset, retSize)
                let _gas = self.pop();
                let _addr = self.pop();
                let _value = self.pop();
                let args_offset = self.pop();
                let args_size = self.pop();
                let ret_offset = self.pop();
                let ret_size = self.pop();
                self.handle_call(
                    insn.pc,
                    "call",
                    args_offset,
                    args_size,
                    ret_offset,
                    ret_size,
                );
                self.push(SymVal::Unknown(insn.opcode.name.to_string()));
            }
            0xf4 | 0xfa => {
                // DELEGATECALL / STATICCALL(gas, addr, argsOffset, argsSize, retOffset, retSize)
                let _gas = self.pop();
                let _addr = self.pop();
                let args_offset = self.pop();
                let args_size = self.pop();
                let ret_offset = self.pop();
                let ret_size = self.pop();
                let label = if byte == 0xfa {
                    "staticcall"
                } else {
                    "delegatecall"
                };
                self.handle_call(insn.pc, label, args_offset, args_size, ret_offset, ret_size);
                self.push(SymVal::Unknown(insn.opcode.name.to_string()));
            }
            0xf3 | 0xfd => {
                // RETURN / REVERT(offset, size)
                let offset = self.pop();
                let size = self.pop();
                let width = size.as_const().unwrap_or(0);
                let region = self.region_of(&offset);
                self.record_access();
                let consumer = if byte == 0xf3 { "return" } else { "revert" };
                self.record_consumer(&region, consumer, width);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = self.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    self.push(SymVal::Unknown(insn.opcode.name.to_string()));
                }
            }
        }
    }

    fn handle_mload(&mut self, pc: usize, offset: &SymVal) -> SymVal {
        if offset.as_const() == Some(0x40) {
            self.saw_free_ptr_read = true;
            self.record_access();

            if let Some(write_pc) = self.pending_static_past_write.take() {
                self.push_dirty(
                    pc,
                    format!(
                        "fixed-offset write past 0x40 at pc {write_pc} before allocation read of 0x40"
                    ),
                );
            }

            if !self.heap_base_safe {
                return SymVal::Unknown("uninitialized_free_ptr".to_string());
            }

            if let Some(current_id) = self.current_alloc_id {
                let mut reported = false;
                let mut reuse = false;
                if let Some(alloc) = self.allocations.get_mut(&current_id)
                    && !alloc.bumped
                {
                    reuse = true;
                    if alloc.writes_since_alloc > 0 && !alloc.leak_reported {
                        alloc.leak_reported = true;
                        reported = true;
                    }
                }
                if reported {
                    self.push_dirty(
                        pc,
                        format!(
                            "reused free-memory pointer alloc_{current_id} without advancing 0x40"
                        ),
                    );
                }
                if reuse {
                    return SymVal::HeapPtr {
                        alloc_id: current_id,
                        offset: 0,
                        symbolic_offset: false,
                    };
                }
            }

            if self.allocations.len() >= MAX_HEAP_ALLOCATIONS {
                return SymVal::Unknown("alloc_limit".to_string());
            }
            let id = self.next_alloc_id;
            self.next_alloc_id = self.next_alloc_id.saturating_add(1);
            self.allocations.insert(
                id,
                AllocRecord {
                    id,
                    alloc_pc: pc,
                    bump_pc: None,
                    size: None,
                    bumped: false,
                    writes_since_alloc: 0,
                    leak_reported: false,
                    access_count: 0,
                },
            );
            self.current_alloc_id = Some(id);
            return SymVal::HeapPtr {
                alloc_id: id,
                offset: 0,
                symbolic_offset: false,
            };
        }

        self.record_access();
        let region = self.region_of(offset);
        if let MemRegion::StaticOffset { .. } = region {
            self.static_accesses = self.static_accesses.saturating_add(1);
        }
        if let MemRegion::HeapObject { alloc_id, .. } = &region
            && let Some(alloc) = self.allocations.get_mut(alloc_id)
        {
            alloc.access_count = alloc.access_count.saturating_add(1);
        }

        self.forward_load(pc, region)
    }

    fn forward_load(&mut self, pc: usize, region: MemRegion) -> SymVal {
        let access = MemAccess {
            region: region.clone(),
            width: 32,
        };
        let old_stores = std::mem::take(&mut self.stores);
        let mut kept = Vec::with_capacity(old_stores.len());
        let mut result = SymVal::Unknown("mload".to_string());
        let mut decided = false;

        for store in old_stores.into_iter().rev() {
            let compare = AliasOracle::compare(
                &access,
                &MemAccess {
                    region: store.region.clone(),
                    width: store.width,
                },
            );
            self.record_alias(compare);
            if !decided && compare != AliasResult::NoAlias {
                if compare == AliasResult::MustAlias && store.width == access.width {
                    result = store.value.clone();
                    if store.direct
                        && !matches!(result, SymVal::Unknown(_))
                        && self.load_forwardings.len() < MAX_FORWARDINGS
                    {
                        self.load_forwardings.push(LoadForwarding {
                            load_pc: pc,
                            store_pc: store.pc,
                            region: store.region.describe(),
                            width: store.width,
                            value: result.render(),
                        });
                    }
                } else {
                    result = SymVal::Unknown("mload_may_alias".to_string());
                }
                decided = true;
            }
            kept.push(store);
        }
        kept.reverse();
        self.stores = kept;
        result
    }

    fn handle_store(
        &mut self,
        pc: usize,
        offset: &SymVal,
        width: u64,
        value: SymVal,
        direct: bool,
    ) {
        let region = self.region_of(offset);
        self.record_access();

        if matches!(region, MemRegion::FreeMemPtrSlot) {
            if width == 32 {
                self.handle_free_ptr_write(pc, &value);
            } else {
                self.heap_base_safe = false;
                self.heap_sizes_exact = false;
                self.current_alloc_id = None;
            }
        }
        if overlaps_zero_slot(&region, width) {
            self.push_zero_event(pc, value.provably_zero());
        }
        if let MemRegion::StaticOffset { offset } = &region {
            self.static_accesses = self.static_accesses.saturating_add(1);
            if *offset >= 0x80 && (self.saw_free_ptr_init || self.saw_free_ptr_read) {
                self.pending_static_past_write = Some(pc);
            }
        }
        if let MemRegion::HeapObject { alloc_id, .. } = &region {
            let alloc_id = *alloc_id;
            let is_current = self.current_alloc_id == Some(alloc_id);
            if let Some(alloc) = self.allocations.get_mut(&alloc_id) {
                alloc.access_count = alloc.access_count.saturating_add(1);
                if is_current && !alloc.bumped {
                    alloc.writes_since_alloc = alloc.writes_since_alloc.saturating_add(1);
                }
            }
        }

        match &region {
            MemRegion::Scratch { .. }
            | MemRegion::HeapObject { .. }
            | MemRegion::StaticOffset { .. } => self.record_buffer_write(&region),
            MemRegion::FreeMemPtrSlot | MemRegion::ZeroSlot | MemRegion::Unknown => {}
        }

        self.invalidate_and_store(
            MemAccess {
                region: region.clone(),
                width,
            },
            StoredValue {
                pc,
                region,
                width,
                value,
                direct,
            },
        );
    }

    fn handle_free_ptr_write(&mut self, pc: usize, value: &SymVal) {
        match value {
            SymVal::Const(v) => {
                if *v >= 0x80 {
                    self.saw_free_ptr_init = true;
                    self.heap_base_safe = true;
                } else {
                    self.heap_base_safe = false;
                }
                if !self.allocations.is_empty() {
                    self.heap_sizes_exact = false;
                }
                self.current_alloc_id = None;
            }
            SymVal::HeapPtr {
                alloc_id,
                offset,
                symbolic_offset,
            } => {
                self.saw_free_ptr_bump = true;
                if *symbolic_offset {
                    // The advanced free pointer is no longer provably >= 0x80
                    // and cannot be used to bound future allocations.
                    self.heap_base_safe = false;
                    self.heap_sizes_exact = false;
                }
                if self.current_alloc_id == Some(*alloc_id) {
                    if let Some(alloc) = self.allocations.get_mut(alloc_id) {
                        alloc.bumped = true;
                        alloc.bump_pc = Some(pc);
                        alloc.size = if *symbolic_offset {
                            None
                        } else {
                            Some(*offset)
                        };
                    }
                } else {
                    // Advancing the free pointer from a stale allocation can move
                    // it back over live objects; stop trusting cross-allocation
                    // bounds from here on.
                    self.heap_sizes_exact = false;
                }
                self.pending_static_past_write = None;
            }
            _ => {
                self.heap_base_safe = false;
                self.heap_sizes_exact = false;
                self.current_alloc_id = None;
            }
        }
    }

    fn handle_bulk_write(&mut self, pc: usize, dest: &SymVal, width: u64, label: &str) {
        let region = self.region_of(dest);
        self.record_access();
        if matches!(region, MemRegion::FreeMemPtrSlot) {
            // Bulk external data copied over the free-memory pointer makes the
            // allocator base unknown.
            self.heap_base_safe = false;
            self.heap_sizes_exact = false;
            self.current_alloc_id = None;
        }
        if overlaps_zero_slot(&region, width) {
            self.push_zero_event(pc, false);
        }
        if let MemRegion::StaticOffset { .. } = region {
            self.static_accesses = self.static_accesses.saturating_add(1);
        }
        if let MemRegion::HeapObject { alloc_id, .. } = &region {
            let alloc_id = *alloc_id;
            let is_current = self.current_alloc_id == Some(alloc_id);
            if let Some(alloc) = self.allocations.get_mut(&alloc_id) {
                alloc.access_count = alloc.access_count.saturating_add(1);
                if is_current && !alloc.bumped {
                    alloc.writes_since_alloc = alloc.writes_since_alloc.saturating_add(1);
                }
            }
        }
        match &region {
            MemRegion::Scratch { .. }
            | MemRegion::HeapObject { .. }
            | MemRegion::StaticOffset { .. } => self.record_buffer_write(&region),
            MemRegion::FreeMemPtrSlot | MemRegion::ZeroSlot | MemRegion::Unknown => {}
        }
        self.invalidate_and_store(
            MemAccess {
                region: region.clone(),
                width,
            },
            StoredValue {
                pc,
                region,
                width,
                value: SymVal::Unknown(label.to_string()),
                direct: false,
            },
        );
    }

    fn handle_call(
        &mut self,
        pc: usize,
        label: &str,
        args_offset: SymVal,
        args_size: SymVal,
        ret_offset: SymVal,
        ret_size: SymVal,
    ) {
        let args_region = self.region_of(&args_offset);
        self.record_access();
        self.record_consumer(&args_region, label, args_size.as_const().unwrap_or(0));

        match ret_size.as_const() {
            Some(0) => {}
            Some(size) => self.handle_bulk_write(pc, &ret_offset, size, "call_return"),
            None => {
                // An unknown return size may overwrite any cached memory range.
                self.handle_bulk_write(pc, &ret_offset, 0, "call_return");
            }
        }
    }

    fn invalidate_and_store(&mut self, access: MemAccess, store: StoredValue) {
        let old_stores = std::mem::take(&mut self.stores);
        let mut kept = Vec::with_capacity(old_stores.len());
        for old in old_stores {
            let compare = AliasOracle::compare(
                &access,
                &MemAccess {
                    region: old.region.clone(),
                    width: old.width,
                },
            );
            self.record_alias(compare);
            if compare == AliasResult::NoAlias {
                kept.push(old);
            }
        }
        if kept.len() >= MAX_MEMORY_STORES {
            kept.remove(0);
        }
        kept.push(store);
        self.stores = kept;
    }

    fn finish(mut self, instruction_count: usize) -> MemoryLayoutReport {
        let architecture =
            if self.saw_free_ptr_init || self.saw_free_ptr_bump || self.saw_free_ptr_read {
                MemoryArchitecture::SolidityFreeMemPtr
            } else if self.static_accesses > 0 {
                MemoryArchitecture::VyperStaticFrame
            } else {
                MemoryArchitecture::YulScratchOnly
            };

        let mut safety_findings = Vec::new();
        if architecture == MemoryArchitecture::SolidityFreeMemPtr {
            for event in &self.pending_zeros {
                if !event.value_zero {
                    safety_findings.push(SafetyFinding {
                        kind: FindingKind::ZeroSlotCorruption,
                        severity: Severity::High,
                        pc: event.pc,
                        detail: "non-zero write to Solidity zero slot at 0x60".to_string(),
                    });
                }
            }
            for event in &self.pending_dirty {
                safety_findings.push(SafetyFinding {
                    kind: FindingKind::DirtyScratchLeak,
                    severity: Severity::Medium,
                    pc: event.pc,
                    detail: event.detail.clone(),
                });
            }
        }
        safety_findings.sort_by(|a, b| {
            (a.pc, a.kind, a.severity, a.detail.as_str()).cmp(&(
                b.pc,
                b.kind,
                b.severity,
                b.detail.as_str(),
            ))
        });
        safety_findings.truncate(MAX_FINDINGS);

        let zero_slot_severity = if safety_findings
            .iter()
            .any(|finding| finding.kind == FindingKind::ZeroSlotCorruption)
        {
            Severity::High
        } else {
            Severity::Safe
        };

        let heap_allocations = self
            .allocations
            .into_values()
            .map(|alloc| HeapAllocationInfo {
                alloc_id: alloc.id,
                alloc_pc: alloc.alloc_pc,
                bump_pc: alloc.bump_pc,
                size: alloc.size,
                access_count: alloc.access_count,
            })
            .collect();

        let buffers = self
            .buffers
            .into_values()
            .map(|record| BufferSummary {
                region: record.region,
                purpose: classify_purpose(&record.consumers),
                write_count: record.writes,
                consumers: record.consumers.into_iter().collect(),
            })
            .collect();

        self.load_forwardings.sort_by(|a, b| {
            (a.load_pc, a.store_pc, a.region.as_str(), a.width).cmp(&(
                b.load_pc,
                b.store_pc,
                b.region.as_str(),
                b.width,
            ))
        });
        self.load_forwardings.truncate(MAX_FORWARDINGS);

        MemoryLayoutReport {
            architecture,
            heap_allocations,
            alias_stats: self.alias_stats,
            buffers,
            safety_findings,
            load_forwardings: self.load_forwardings,
            memory_access_count: self.memory_access_count,
            instruction_count,
            zero_slot_severity,
        }
    }
}

fn classify_purpose(consumers: &BTreeSet<String>) -> BufferPurpose {
    if consumers.contains("keccak256") {
        BufferPurpose::MappingKey
    } else if consumers.iter().any(|c| {
        matches!(
            c.as_str(),
            "call" | "callcode" | "staticcall" | "delegatecall"
        )
    }) {
        BufferPurpose::OutboundCalldata
    } else if consumers.contains("return") {
        BufferPurpose::AbiReturn
    } else if consumers.contains("revert") {
        BufferPurpose::RevertPayload
    } else if consumers.iter().any(|c| c.starts_with("log")) {
        BufferPurpose::EventData
    } else {
        BufferPurpose::LocalStruct
    }
}

// ---------------------------------------------------------------------------
// Test bytecode builder and offline research tests.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm(Vec<u8>);

impl Asm {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn op(mut self, byte: u8) -> Self {
        self.0.push(byte);
        self
    }

    fn push_u64(mut self, value: u64) -> Self {
        if value == 0 {
            self.0.extend_from_slice(&[0x60, 0x00]);
            return self;
        }
        let bytes = value.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let significant = &bytes[start..];
        self.0.push(0x5f + significant.len() as u8);
        self.0.extend_from_slice(significant);
        self
    }

    /// Emit `MSTORE(offset, value)`.
    fn mstore_const(self, offset: u64, value: u64) -> Self {
        self.push_u64(value).push_u64(offset).op(0x52)
    }

    /// Precondition: stack top is an allocation pointer; bump `0x40` by `size`
    /// while preserving the original pointer on the stack.
    fn alloc_bump(self, size: u64) -> Self {
        self.op(0x80)
            .push_u64(size)
            .op(0x01)
            .push_u64(0x40)
            .op(0x52)
    }

    /// `ptr = MLOAD(0x40); MSTORE(0x40, ptr + size)`, leaving `ptr` on the stack.
    fn allocate(self, size: u64) -> Self {
        self.push_u64(0x40).op(0x51).alloc_bump(size)
    }

    /// Precondition: stack top is `ptr`. Emit `MSTORE(ptr + offset, value)` and keep `ptr`.
    fn store_at_ptr_offset(self, offset: u64, value: u64) -> Self {
        let mut asm = self.op(0x80);
        if offset != 0 {
            asm = asm.push_u64(offset).op(0x01);
        }
        asm.push_u64(value).op(0x90).op(0x52)
    }

    /// Precondition: stack top is `ptr`. Emit `MLOAD(ptr + offset)` and keep `ptr`.
    fn load_at_ptr_offset(self, offset: u64) -> Self {
        let mut asm = self.op(0x80);
        if offset != 0 {
            asm = asm.push_u64(offset).op(0x01);
        }
        asm.op(0x51)
    }

    fn stop(self) -> Self {
        self.op(0x00)
    }

    fn bytes(self) -> Vec<u8> {
        self.0
    }
}

fn solidity_init(asm: Asm) -> Asm {
    asm.mstore_const(0x40, 0x80)
}

#[test]
fn recovers_sequential_solidity_heap_allocations() {
    let code = solidity_init(Asm::new())
        .allocate(0x40)
        .store_at_ptr_offset(0x20, 0xaa)
        .op(0x50)
        .allocate(0x20)
        .store_at_ptr_offset(0x00, 0xbb)
        .load_at_ptr_offset(0x00)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert_eq!(report.heap_allocations.len(), 2);
    assert_eq!(report.heap_allocations[0].alloc_id, 0);
    assert_eq!(report.heap_allocations[0].size, Some(0x40));
    assert!(report.heap_allocations[0].bump_pc.is_some());
    assert_eq!(report.heap_allocations[1].alloc_id, 1);
    assert_eq!(report.heap_allocations[1].size, Some(0x20));
    assert!(report.alias_stats.no_alias > 0);
    assert!(report.alias_stats.must_alias > 0);
}

#[test]
fn alias_oracle_distinct_heap_allocations_are_no_alias() {
    let a = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 0,
            offset: 0x20,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 32,
    };
    let b = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 1,
            offset: 0,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 32,
    };
    assert_eq!(AliasOracle::compare(&a, &b), AliasResult::NoAlias);
    assert_eq!(AliasOracle::compare(&b, &a), AliasResult::NoAlias);
}

#[test]
fn alias_oracle_scratch_vs_heap_and_fixed_slots_no_alias() {
    let scratch_key = MemAccess {
        region: MemRegion::Scratch { offset: 0x00 },
        width: 0x40,
    };
    let heap = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 3,
            offset: 0x00,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 0x40,
    };
    assert_eq!(
        AliasOracle::compare(&scratch_key, &heap),
        AliasResult::NoAlias
    );

    let free_ptr = MemAccess {
        region: MemRegion::FreeMemPtrSlot,
        width: 32,
    };
    let zero_slot = MemAccess {
        region: MemRegion::ZeroSlot,
        width: 32,
    };
    assert_eq!(
        AliasOracle::compare(&free_ptr, &zero_slot),
        AliasResult::NoAlias
    );
    assert_eq!(
        AliasOracle::compare(&scratch_key, &free_ptr),
        AliasResult::NoAlias
    );
    assert_eq!(
        AliasOracle::compare(&heap, &zero_slot),
        AliasResult::NoAlias
    );
}

#[test]
fn alias_oracle_non_overlapping_fields_are_no_alias() {
    let field0 = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 2,
            offset: 0x00,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 0x20,
    };
    let field1 = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 2,
            offset: 0x20,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 0x20,
    };
    assert_eq!(AliasOracle::compare(&field0, &field1), AliasResult::NoAlias);

    let s0 = MemAccess {
        region: MemRegion::StaticOffset { offset: 0x80 },
        width: 0x20,
    };
    let s1 = MemAccess {
        region: MemRegion::StaticOffset { offset: 0xa0 },
        width: 0x20,
    };
    assert_eq!(AliasOracle::compare(&s0, &s1), AliasResult::NoAlias);
}

#[test]
fn alias_oracle_exact_region_offset_is_must_alias() {
    let region = MemRegion::HeapObject {
        alloc_id: 7,
        offset: 0x20,
        symbolic_offset: false,
        size: Some(0x40),
    };
    let a = MemAccess {
        region: region.clone(),
        width: 32,
    };
    let b = MemAccess { region, width: 32 };
    assert_eq!(AliasOracle::compare(&a, &b), AliasResult::MustAlias);

    let scratch = MemAccess {
        region: MemRegion::Scratch { offset: 0x20 },
        width: 32,
    };
    assert_eq!(
        AliasOracle::compare(&scratch, &scratch),
        AliasResult::MustAlias
    );
}

#[test]
fn alias_oracle_partial_overlap_is_may_alias() {
    let low = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 0,
            offset: 0x00,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 0x20,
    };
    let high = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 0,
            offset: 0x10,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 0x20,
    };
    assert_eq!(AliasOracle::compare(&low, &high), AliasResult::MayAlias);

    let fixed_low = MemAccess {
        region: MemRegion::StaticOffset { offset: 0x90 },
        width: 0x20,
    };
    let fixed_high = MemAccess {
        region: MemRegion::StaticOffset { offset: 0xa0 },
        width: 0x20,
    };
    assert_eq!(
        AliasOracle::compare(&fixed_low, &fixed_high),
        AliasResult::MayAlias
    );
}

#[test]
fn alias_oracle_symbolic_and_unknown_offsets_are_may_alias() {
    let symbolic = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 0,
            offset: 0x20,
            symbolic_offset: true,
            size: None,
        },
        width: 32,
    };
    let concrete = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 0,
            offset: 0x20,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 32,
    };
    assert_eq!(
        AliasOracle::compare(&symbolic, &concrete),
        AliasResult::MayAlias
    );

    let unknown = MemAccess {
        region: MemRegion::Unknown,
        width: 32,
    };
    assert_eq!(
        AliasOracle::compare(&unknown, &concrete),
        AliasResult::MayAlias
    );
}

#[test]
fn bytecode_partial_overlap_mstore_0x80_mload_0x90_is_may_alias() {
    let code = Asm::new()
        .mstore_const(0x80, 0xdead)
        .push_u64(0x90)
        .op(0x51)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::VyperStaticFrame);
    assert!(report.alias_stats.may_alias >= 1);
    assert!(report.load_forwardings.is_empty());
}

#[test]
fn classifies_vyper_static_frame() {
    let code = Asm::new()
        .mstore_const(0x80, 0x11)
        .mstore_const(0xa0, 0x22)
        .push_u64(0x80)
        .op(0x51)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::VyperStaticFrame);
    assert!(report.heap_allocations.is_empty());
    let regions: Vec<&str> = report.buffers.iter().map(|b| b.region.as_str()).collect();
    assert!(regions.contains(&"static_0x80"));
    assert!(regions.contains(&"static_0xa0"));
}

#[test]
fn classifies_yul_scratch_only() {
    let code = Asm::new()
        .mstore_const(0x00, 0x11)
        .mstore_const(0x20, 0x03)
        .push_u64(0x40)
        .push_u64(0x00)
        .op(0x20)
        .op(0x50)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::YulScratchOnly);
    assert!(report.heap_allocations.is_empty());
    let scratch = report
        .buffers
        .iter()
        .find(|b| b.region == "scratch")
        .expect("scratch buffer should be classified");
    assert_eq!(scratch.purpose, BufferPurpose::MappingKey);
    assert_eq!(scratch.write_count, 2);
    assert!(scratch.consumers.contains(&"keccak256".to_string()));
}

#[test]
fn classifies_solidity_buffers_mapping_key_outbound_calldata_abi_return() {
    let mut asm = solidity_init(Asm::new());
    // Scratch mapping key: keccak256(0x00, 0x40).
    asm = asm
        .mstore_const(0x00, 0x11)
        .mstore_const(0x20, 0x03)
        .push_u64(0x40)
        .push_u64(0x00)
        .op(0x20)
        .op(0x50);

    // alloc_0 (0x40 bytes) used as outbound CALL calldata.
    asm = asm.allocate(0x40).store_at_ptr_offset(0x00, 0x1111);
    asm = asm
        .push_u64(0x00) // retSize
        .push_u64(0x00) // retOffset
        .push_u64(0x40) // argsSize
        .op(0x83) // DUP4: copy ptr (argsOffset) to top
        .push_u64(0x00) // value
        .push_u64(0x00) // address
        .push_u64(0x00) // gas
        .op(0xf1) // CALL
        .op(0x50); // POP leftover ptr

    // alloc_1 (0x20 bytes) returned as ABI payload.
    asm = asm
        .allocate(0x20)
        .store_at_ptr_offset(0x00, 0x2222)
        .push_u64(0x20)
        .op(0x90) // SWAP1 -> [size, offset]
        .op(0xf3); // RETURN

    let report = analyze_memory_layout(&asm.bytes());

    assert_eq!(report.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert_eq!(report.heap_allocations.len(), 2);
    assert!(report.alias_stats.no_alias > 0);

    let scratch = report
        .buffers
        .iter()
        .find(|b| b.region == "scratch")
        .expect("scratch mapping key buffer");
    assert_eq!(scratch.purpose, BufferPurpose::MappingKey);

    let outbound = report
        .buffers
        .iter()
        .find(|b| b.region == "heap_alloc_0")
        .expect("outbound calldata buffer");
    assert_eq!(outbound.purpose, BufferPurpose::OutboundCalldata);
    assert!(outbound.consumers.contains(&"call".to_string()));

    let abi_return = report
        .buffers
        .iter()
        .find(|b| b.region == "heap_alloc_1")
        .expect("ABI return buffer");
    assert_eq!(abi_return.purpose, BufferPurpose::AbiReturn);
    assert!(abi_return.consumers.contains(&"return".to_string()));
}

#[test]
fn classifies_revert_event_and_local_struct_buffers() {
    let code = Asm::new()
        .mstore_const(0x80, 0xaa) // LocalStruct
        .mstore_const(0xc0, 0xbb) // EventData
        .push_u64(0x20)
        .push_u64(0xc0)
        .op(0xa0) // LOG0
        .mstore_const(0xa0, 0xcc) // RevertPayload
        .push_u64(0x20)
        .push_u64(0xa0)
        .op(0xfd) // REVERT
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::VyperStaticFrame);
    let purpose_of = |region: &str| {
        report
            .buffers
            .iter()
            .find(|b| b.region == region)
            .map(|b| b.purpose)
    };
    assert_eq!(purpose_of("static_0x80"), Some(BufferPurpose::LocalStruct));
    assert_eq!(
        purpose_of("static_0xa0"),
        Some(BufferPurpose::RevertPayload)
    );
    assert_eq!(purpose_of("static_0xc0"), Some(BufferPurpose::EventData));
}

#[test]
fn zero_slot_corruption_is_high_in_solidity() {
    let code = solidity_init(Asm::new())
        .mstore_const(0x60, 0x01)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert_eq!(report.zero_slot_severity, Severity::High);
    assert!(report.safety_findings.iter().any(|finding| {
        finding.kind == FindingKind::ZeroSlotCorruption && finding.severity == Severity::High
    }));
}

#[test]
fn zero_slot_clean_zero_write_is_safe() {
    let code = solidity_init(Asm::new())
        .mstore_const(0x60, 0x00)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert_eq!(report.zero_slot_severity, Severity::Safe);
    assert!(
        !report
            .safety_findings
            .iter()
            .any(|finding| finding.kind == FindingKind::ZeroSlotCorruption)
    );
}

#[test]
fn dirty_scratch_leak_reused_allocation_is_medium() {
    let code = solidity_init(Asm::new())
        .push_u64(0x40)
        .op(0x51) // alloc_0 ptr
        .push_u64(0x01)
        .op(0x90)
        .op(0x52) // MSTORE(ptr0, 1) without bump
        .push_u64(0x40)
        .op(0x51) // second MLOAD(0x40) reuses alloc_0
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert!(report.safety_findings.iter().any(|finding| {
        finding.kind == FindingKind::DirtyScratchLeak && finding.severity == Severity::Medium
    }));
}

#[test]
fn dirty_scratch_leak_direct_write_past_0x40() {
    let code = solidity_init(Asm::new())
        .mstore_const(0x80, 0x01)
        .push_u64(0x40)
        .op(0x51)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert!(report.safety_findings.iter().any(|finding| {
        finding.kind == FindingKind::DirtyScratchLeak && finding.severity == Severity::Medium
    }));
}

#[test]
fn load_forwarding_across_allocations_uses_no_alias() {
    let code = solidity_init(Asm::new())
        .allocate(0x40) // alloc_0
        .store_at_ptr_offset(0x20, 0xdead)
        .allocate(0x40) // alloc_1
        .store_at_ptr_offset(0x00, 0xbeef)
        .op(0x50) // POP alloc_1 pointer, keep alloc_0 pointer
        .load_at_ptr_offset(0x20) // MLOAD(alloc_0 + 0x20)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.heap_allocations.len(), 2);
    assert_eq!(report.heap_allocations[0].alloc_id, 0);
    assert_eq!(report.heap_allocations[1].alloc_id, 1);
    assert!(report.alias_stats.no_alias > 0);

    let forwarded = report
        .load_forwardings
        .iter()
        .find(|f| f.value == "0xdead")
        .expect("MLOAD(alloc_0 + 0x20) should forward the MSTORE value 0xdead");
    assert!(forwarded.load_pc > forwarded.store_pc);
    assert_eq!(forwarded.region, "heap_alloc_0+0x20");
}

#[test]
fn calldatacopy_invalidates_prior_store() {
    let code = Asm::new()
        .mstore_const(0x80, 0xdead)
        .push_u64(0x20) // size
        .push_u64(0x04) // src offset
        .push_u64(0x80) // dest offset
        .op(0x37) // CALLDATACOPY
        .push_u64(0x80)
        .op(0x51) // MLOAD(0x80)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::VyperStaticFrame);
    assert!(
        !report.load_forwardings.iter().any(|f| f.value == "0xdead"),
        "CALLDATACOPY must invalidate the prior MSTORE"
    );
    assert!(report.alias_stats.must_alias >= 1);
}

#[test]
fn mcopy_invalidates_prior_store() {
    let code = Asm::new()
        .mstore_const(0x80, 0xdead)
        .push_u64(0x20) // size
        .push_u64(0x00) // src offset
        .push_u64(0x80) // dest offset
        .op(0x5e) // MCOPY
        .push_u64(0x80)
        .op(0x51) // MLOAD(0x80)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::VyperStaticFrame);
    assert!(
        !report.load_forwardings.iter().any(|f| f.value == "0xdead"),
        "MCOPY must invalidate the prior MSTORE"
    );
    assert!(report.alias_stats.must_alias >= 1);
}

#[test]
fn empty_bytecode_produces_bounded_deterministic_report() {
    let report = analyze_memory_layout(&[]);
    assert_eq!(report.architecture, MemoryArchitecture::YulScratchOnly);
    assert_eq!(report.instruction_count, 0);
    assert!(report.heap_allocations.is_empty());
    assert!(report.buffers.is_empty());
    assert!(report.safety_findings.is_empty());
    assert!(report.load_forwardings.is_empty());
    assert_eq!(report.zero_slot_severity, Severity::Safe);

    let json_a = serde_json::to_string_pretty(&report).expect("serialize empty report");
    let json_b = serde_json::to_string_pretty(&report).expect("serialize empty report");
    assert_eq!(json_a, json_b);
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_zero_panics() {
    // Repeat a 12-byte allocator bump sequence 2048 times = 24 KiB exactly.
    let mut code = Vec::with_capacity(24 * 1024);
    for _ in 0..2048 {
        code.extend_from_slice(&[0x60, 0x40, 0x51, 0x80, 0x60, 0x20, 0x01, 0x60, 0x40, 0x52]);
        code.extend_from_slice(&[0x50, 0x00]); // POP; STOP (keeps each chunk 12 bytes)
    }
    assert_eq!(code.len(), 24 * 1024);

    let report_a = analyze_memory_layout(&code);
    let report_b = analyze_memory_layout(&code);

    assert!(report_a.heap_allocations.len() <= MAX_HEAP_ALLOCATIONS);
    assert!(report_a.safety_findings.len() <= MAX_FINDINGS);
    assert!(report_a.buffers.len() <= MAX_BUFFERS);
    assert!(report_a.load_forwardings.len() <= MAX_FORWARDINGS);
    assert_eq!(report_a, report_b);
    assert_eq!(
        serde_json::to_string(&report_a).expect("serialize adversarial report"),
        serde_json::to_string(&report_b).expect("serialize adversarial report")
    );
}

#[test]
fn rich_report_json_is_deterministic_and_roundtrips() {
    let code = solidity_init(Asm::new())
        .mstore_const(0x00, 0x11)
        .mstore_const(0x20, 0x03)
        .push_u64(0x40)
        .push_u64(0x00)
        .op(0x20)
        .op(0x50)
        .allocate(0x40)
        .store_at_ptr_offset(0x20, 0xdead)
        .op(0x50)
        .allocate(0x20)
        .store_at_ptr_offset(0x00, 0xbeef)
        .stop()
        .bytes();

    let report_a = analyze_memory_layout(&code);
    let report_b = analyze_memory_layout(&code);
    let json_a = serde_json::to_string_pretty(&report_a).expect("serialize report");
    let json_b = serde_json::to_string_pretty(&report_b).expect("serialize report");
    assert_eq!(json_a, json_b);

    let parsed: MemoryLayoutReport = serde_json::from_str(&json_a).expect("parse report");
    assert_eq!(parsed, report_a);
    assert_eq!(parsed.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert_eq!(parsed.heap_allocations.len(), 2);
}

#[test]
fn alias_oracle_heap_alloc_zero_vs_static_0x80_is_may_alias() {
    let heap0 = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 0,
            offset: 0,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 32,
    };
    let static_80 = MemAccess {
        region: MemRegion::StaticOffset { offset: 0x80 },
        width: 32,
    };
    assert_eq!(
        AliasOracle::compare(&heap0, &static_80),
        AliasResult::MayAlias
    );
    assert_eq!(
        AliasOracle::compare(&static_80, &heap0),
        AliasResult::MayAlias
    );
}

#[test]
fn alias_oracle_mstore8_vs_mload_same_offset_is_may_alias() {
    let byte = MemAccess {
        region: MemRegion::StaticOffset { offset: 0x80 },
        width: 1,
    };
    let word = MemAccess {
        region: MemRegion::StaticOffset { offset: 0x80 },
        width: 32,
    };
    assert_eq!(AliasOracle::compare(&byte, &word), AliasResult::MayAlias);
    assert_eq!(AliasOracle::compare(&word, &byte), AliasResult::MayAlias);

    // One-byte tail overlap between two full-word accesses.
    let low = MemAccess {
        region: MemRegion::StaticOffset { offset: 0x80 },
        width: 32,
    };
    let high = MemAccess {
        region: MemRegion::StaticOffset { offset: 0x9f },
        width: 32,
    };
    assert_eq!(AliasOracle::compare(&low, &high), AliasResult::MayAlias);
}

#[test]
fn bytecode_mstore8_then_mload_same_offset_is_not_forwarded() {
    let code = Asm::new()
        .push_u64(0xaa)
        .push_u64(0x80)
        .op(0x53) // MSTORE8(0x80, 0xaa)
        .push_u64(0x80)
        .op(0x51) // MLOAD(0x80)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert!(
        !report.load_forwardings.iter().any(|f| f.value == "0xaa"),
        "MSTORE8 width 1 must not be forwarded to MLOAD width 32"
    );
    assert!(report.alias_stats.may_alias >= 1);
}

#[test]
fn alias_oracle_offset_plus_width_overflow_is_may_alias() {
    let max_static_a = MemAccess {
        region: MemRegion::StaticOffset { offset: u64::MAX },
        width: 32,
    };
    let max_static_b = max_static_a.clone();
    assert_eq!(
        AliasOracle::compare(&max_static_a, &max_static_b),
        AliasResult::MayAlias
    );

    let max_heap = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 0,
            offset: u64::MAX,
            symbolic_offset: false,
            size: Some(0x40),
        },
        width: 32,
    };
    assert_eq!(
        AliasOracle::compare(&max_heap, &max_heap.clone()),
        AliasResult::MayAlias
    );

    // Bytecode path: an overflowing offset must not forward stale values.
    let code = Asm::new()
        .mstore_const(u64::MAX, 0xdead)
        .push_u64(u64::MAX)
        .op(0x51) // MLOAD(u64::MAX)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);
    assert!(
        !report.load_forwardings.iter().any(|f| f.value == "0xdead"),
        "overflowing offset access must not forward cached MSTORE"
    );
}

#[test]
fn vyper_static_frame_0x60_write_is_not_zero_slot_corruption() {
    let code = Asm::new()
        .mstore_const(0x80, 0x11)
        .mstore_const(0x60, 0x01)
        .push_u64(0x80)
        .op(0x51)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::VyperStaticFrame);
    assert_eq!(report.zero_slot_severity, Severity::Safe);
    assert!(
        !report
            .safety_findings
            .iter()
            .any(|finding| finding.kind == FindingKind::ZeroSlotCorruption)
    );
}

#[test]
fn solidity_zero_slot_zero_write_is_never_flagged() {
    let code = solidity_init(Asm::new())
        .mstore_const(0x60, 0x00)
        .mstore_const(0x80, 0x11)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert_eq!(report.zero_slot_severity, Severity::Safe);
    assert!(
        !report
            .safety_findings
            .iter()
            .any(|finding| finding.kind == FindingKind::ZeroSlotCorruption)
    );
}

#[test]
fn solidity_unaligned_write_overlapping_zero_slot_is_flagged() {
    let code = solidity_init(Asm::new())
        .mstore_const(0x50, 0x01)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.architecture, MemoryArchitecture::SolidityFreeMemPtr);
    assert_eq!(report.zero_slot_severity, Severity::High);
    assert!(report.safety_findings.iter().any(|finding| {
        finding.kind == FindingKind::ZeroSlotCorruption && finding.severity == Severity::High
    }));
}

#[test]
fn call_return_buffer_invalidates_stale_load_forwarding() {
    let code = Asm::new()
        .mstore_const(0x80, 0xdead)
        .push_u64(0x20) // retSize
        .push_u64(0x80) // retOffset
        .push_u64(0x00) // argsSize
        .push_u64(0x00) // argsOffset
        .push_u64(0x00) // value
        .push_u64(0x00) // address
        .push_u64(0x00) // gas
        .op(0xf1) // CALL
        .op(0x50) // POP success flag
        .push_u64(0x80)
        .op(0x51) // MLOAD(0x80)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert!(
        !report.load_forwardings.iter().any(|f| f.value == "0xdead"),
        "CALL return buffer [0x80..0xa0) must invalidate cached MSTORE(0x80)"
    );
    assert!(report.alias_stats.must_alias >= 1);
}

#[test]
fn call_unknown_return_size_kills_stale_load_forwarding() {
    let code = Asm::new()
        .mstore_const(0x80, 0xdead)
        .push_u64(0x00)
        .op(0x35) // CALLDATALOAD(0): symbolic retSize
        .push_u64(0x80) // retOffset
        .push_u64(0x00) // argsSize
        .push_u64(0x00) // argsOffset
        .push_u64(0x00) // value
        .push_u64(0x00) // address
        .push_u64(0x00) // gas
        .op(0xf1) // CALL
        .op(0x50) // POP success flag
        .push_u64(0x80)
        .op(0x51) // MLOAD(0x80)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert!(
        !report.load_forwardings.iter().any(|f| f.value == "0xdead"),
        "unknown CALL retSize must conservatively invalidate cached stores"
    );
    assert!(report.alias_stats.may_alias >= 1);
}

#[test]
fn oob_write_past_alloc_zero_size_is_may_alias_with_alloc_one() {
    let alloc0_oob = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 0,
            offset: 0x10,
            symbolic_offset: false,
            size: Some(0x20),
        },
        width: 0x20,
    };
    let alloc1 = MemAccess {
        region: MemRegion::HeapObject {
            alloc_id: 1,
            offset: 0,
            symbolic_offset: false,
            size: Some(0x20),
        },
        width: 0x20,
    };
    assert_eq!(
        AliasOracle::compare(&alloc0_oob, &alloc1),
        AliasResult::MayAlias
    );
    assert_eq!(
        AliasOracle::compare(&alloc1, &alloc0_oob),
        AliasResult::MayAlias
    );

    // Bytecode: an out-of-bounds write past alloc_0 must not be forwarded
    // as if alloc_0 and alloc_1 were provably disjoint.
    let code = solidity_init(Asm::new())
        .allocate(0x20)
        .store_at_ptr_offset(0x20, 0xaa)
        .allocate(0x20)
        .store_at_ptr_offset(0x00, 0xbb)
        .op(0x50) // POP alloc_1 pointer, keep alloc_0 pointer
        .load_at_ptr_offset(0x20)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert_eq!(report.heap_allocations.len(), 2);
    assert!(
        !report.load_forwardings.iter().any(|f| f.value == "0xaa"),
        "out-of-bounds store past alloc_0 must not forward across alloc_1"
    );
    assert!(report.alias_stats.may_alias >= 1);
}

#[test]
fn uninitialized_free_ptr_read_does_not_create_heap_object() {
    let code = Asm::new()
        .mstore_const(0x80, 0xdead)
        .push_u64(0x40)
        .op(0x51) // MLOAD(0x40) before any MSTORE(0x40, >=0x80)
        .push_u64(0xaa)
        .op(0x90)
        .op(0x52) // MSTORE(Unknown offset, 0xaa)
        .push_u64(0x80)
        .op(0x51)
        .stop()
        .bytes();
    let report = analyze_memory_layout(&code);

    assert!(report.heap_allocations.is_empty());
    assert!(
        !report.load_forwardings.iter().any(|f| f.value == "0xdead"),
        "uninitialized allocator pointer store must invalidate via Unknown region"
    );
}

#[test]
fn codecopy_and_returndatacopy_invalidate_prior_store() {
    for opcode in [0x39u8, 0x3e] {
        let code = Asm::new()
            .mstore_const(0x80, 0xdead)
            .push_u64(0x20) // size
            .push_u64(0x00) // src offset
            .push_u64(0x80) // dest offset
            .op(opcode)
            .push_u64(0x80)
            .op(0x51) // MLOAD(0x80)
            .stop()
            .bytes();
        let report = analyze_memory_layout(&code);
        assert!(
            !report.load_forwardings.iter().any(|f| f.value == "0xdead"),
            "copy opcode 0x{opcode:02x} must invalidate cached MSTORE(0x80)"
        );
    }
}
