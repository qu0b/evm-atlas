use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use evm_re::{analyze_bytecode, keccak256_hex};
use serde::Serialize;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Research constants & selector verification
// ---------------------------------------------------------------------------

const SEL_PAUSE: &str = "0x8456cb59";
const SEL_UNPAUSE: &str = "0x3f4ba83a";
const SEL_PAUSED: &str = "0x5c975abb";
const SEL_EMERGENCY_WITHDRAW: &str = "0xdb2e21bc";

const MAX_TOTAL_STATES: usize = 48_000;
const MAX_VISITS_PER_STATE: usize = 2;
const MAX_VISITS_PER_BLOCK: usize = 64;
const MAX_STACK: usize = 128;

// ---------------------------------------------------------------------------
// Storage location, access, guard-fact and symbolic domains
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum MappingOrder {
    Solidity,
    Vyper,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum StorageLocation {
    Direct([u8; 32]),
    Mapping { base: [u8; 32], order: MappingOrder },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum StorageIdentity {
    Direct([u8; 32]),
    MappingBase([u8; 32]),
}

impl StorageIdentity {
    fn display(&self) -> String {
        match self {
            StorageIdentity::Direct(word) => format_word(word),
            StorageIdentity::MappingBase(base) => format!("mapping:{}", format_word(base)),
        }
    }
}

impl StorageLocation {
    fn identity(&self) -> StorageIdentity {
        match self {
            StorageLocation::Direct(word) => StorageIdentity::Direct(*word),
            StorageLocation::Mapping { base, .. } => StorageIdentity::MappingBase(*base),
        }
    }

    fn display(&self) -> String {
        match self {
            StorageLocation::Direct(word) => format_word(word),
            StorageLocation::Mapping { base, order } => {
                let order = match order {
                    MappingOrder::Solidity => "solidity",
                    MappingOrder::Vyper => "vyper",
                };
                format!("mapping:{order}:{}", format_word(base))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
enum AccessKind {
    Read,
    Write,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
enum EffectiveMutability {
    Pure,
    View,
    Mutating,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum GuardFact {
    Eq {
        slot: StorageLocation,
        value: [u8; 32],
    },
    NeZero {
        slot: StorageLocation,
    },
    FieldEq {
        slot: StorageLocation,
        shift: u32,
        mask: [u8; 32],
        value: [u8; 32],
    },
    FieldNeZero {
        slot: StorageLocation,
        shift: u32,
        mask: [u8; 32],
    },
    CallerEqSlot {
        slot: StorageLocation,
    },
    CallerEqConst([u8; 32]),
}

type PathFacts = BTreeSet<GuardFact>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Abs {
    Const([u8; 32]),
    SLoad(StorageLocation),
    SLoadBits {
        slot: StorageLocation,
        shift: u32,
        mask: [u8; 32],
    },
    SlotUpdate {
        slot: StorageLocation,
        retained_mask: [u8; 32],
        set_bits: [u8; 32],
    },
    MappingSlot {
        base: [u8; 32],
        order: MappingOrder,
    },
    IsZero(Box<Abs>),
    Eq(Box<Abs>, Box<Abs>),
    Caller,
    CallValue,
    CallData(u64),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AbsState {
    stack: Vec<Abs>,
    mem: BTreeMap<u64, Abs>,
    facts: PathFacts,
}

#[derive(Clone, Debug)]
enum MutationEvent {
    Storage {
        pc: usize,
        kind: AccessKind,
        location: StorageLocation,
        facts: PathFacts,
    },
    ExternalCall {
        pc: usize,
        facts: PathFacts,
    },
}

impl MutationEvent {
    fn pc(&self) -> usize {
        match self {
            MutationEvent::Storage { pc, .. } | MutationEvent::ExternalCall { pc, .. } => *pc,
        }
    }

    fn facts(&self) -> &PathFacts {
        match self {
            MutationEvent::Storage { facts, .. } | MutationEvent::ExternalCall { facts, .. } => {
                facts
            }
        }
    }
}

#[derive(Clone, Debug)]
struct StateWrite {
    slot: StorageLocation,
    value: u8,
    facts: PathFacts,
}

#[derive(Clone, Debug)]
struct BoolWrite {
    slot: StorageLocation,
    value: u8,
}

#[derive(Clone, Debug)]
struct FunctionAnalysis {
    selector: String,
    entry_pc: usize,
    mutability: EffectiveMutability,
    reads: BTreeSet<StorageLocation>,
    writes: BTreeSet<StorageLocation>,
    deletes: BTreeSet<StorageLocation>,
    mutation_events: Vec<MutationEvent>,
    state_checks: BTreeMap<StorageLocation, BTreeSet<u8>>,
    zero_checked_slots: BTreeSet<StorageLocation>,
    state_writes: Vec<StateWrite>,
    bool_writes: Vec<BoolWrite>,
    bounded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum FindingKind {
    PauseGuardCoverageGap,
    IrreversibleOrUnreachableFsmState,
    WriteOnlyDeadStorageSlot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Severity {
    High,
    Medium,
    Low,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Finding {
    kind: FindingKind,
    severity: Severity,
    selector: Option<String>,
    slot: Option<String>,
    state: Option<u8>,
    detail: String,
}

#[derive(Clone, Debug, Serialize)]
struct FunctionMatrixRow {
    selector: String,
    entry_pc: usize,
    mutability: EffectiveMutability,
    reads: Vec<String>,
    writes: Vec<String>,
    deletes: Vec<String>,
    bounded: bool,
}

#[derive(Clone, Debug, Serialize)]
struct InterferenceCell {
    write_write: bool,
    read_write: bool,
}

#[derive(Clone, Debug, Serialize)]
struct InterferenceMatrix {
    functions: Vec<String>,
    cells: Vec<Vec<InterferenceCell>>,
}

#[derive(Clone, Debug, Serialize)]
struct ConflictPair {
    a: String,
    b: String,
    write_write: bool,
    read_write: bool,
    shared_writes: Vec<String>,
    read_write_slots: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct FsmTransition {
    from: u8,
    to: u8,
    selector: String,
}

#[derive(Clone, Debug, Serialize)]
struct FsmSummary {
    slot: String,
    declared_states: Vec<u8>,
    transitions: Vec<FsmTransition>,
}

#[derive(Clone, Debug, Serialize)]
struct ResearchReport {
    functions: Vec<FunctionMatrixRow>,
    matrix: InterferenceMatrix,
    conflicts: Vec<ConflictPair>,
    fsm: Vec<FsmSummary>,
    findings: Vec<Finding>,
}

impl ResearchReport {
    fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    fn to_dot(&self) -> String {
        render_dot(&self.functions, &self.conflicts)
    }

    fn findings_of(&self, kind: FindingKind) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|finding| finding.kind == kind)
            .collect()
    }

    fn function_row(&self, selector: &str) -> Option<&FunctionMatrixRow> {
        self.functions.iter().find(|row| row.selector == selector)
    }
}

// ---------------------------------------------------------------------------
// Small word / fact helpers
// ---------------------------------------------------------------------------

fn word_from_u64(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&value.to_be_bytes());
    out
}

fn word_as_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..32]);
    Some(u64::from_be_bytes(tail))
}

fn word_is_zero(word: &[u8; 32]) -> bool {
    word.iter().all(|&b| b == 0)
}

fn and_word(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn or_word(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn not_word(a: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = !a[i];
    }
    out
}

fn shr_word(word: &[u8; 32], shift: u32) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for (i, dst) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        if src >= 32 {
            break;
        }
        let mut value = word[src] >> bit_shift;
        if bit_shift != 0 && src + 1 < 32 {
            value |= word[src + 1] << (8 - bit_shift);
        }
        *dst = value;
    }
    out
}

fn word_bit(word: &[u8; 32], bit: u32) -> bool {
    if bit >= 256 {
        return false;
    }
    let byte = 31 - (bit / 8) as usize;
    let shift = bit % 8;
    ((word[byte] >> shift) & 1) != 0
}

fn word_lowest_bit(word: &[u8; 32]) -> Option<u32> {
    (0..256u32).find(|&bit| word_bit(word, bit))
}

fn word_count_ones(word: &[u8; 32]) -> u32 {
    word.iter().map(|byte| byte.count_ones()).sum()
}

fn word_run_mask(low: u32, width: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    for bit in low..low.saturating_add(width).min(256) {
        let byte = 31 - (bit / 8) as usize;
        out[byte] |= 1 << (bit % 8);
    }
    out
}

fn format_word(word: &[u8; 32]) -> String {
    match word.iter().position(|&b| b != 0) {
        Some(first) => {
            let raw = hex::encode(&word[first..]);
            let trimmed = raw.trim_start_matches('0');
            if trimmed.is_empty() {
                "0x0".to_string()
            } else {
                format!("0x{trimmed}")
            }
        }
        None => "0x0".to_string(),
    }
}

fn as_const(value: &Abs) -> Option<[u8; 32]> {
    match value {
        Abs::Const(word) => Some(*word),
        _ => None,
    }
}

fn as_u64_value(value: &Abs) -> Option<u64> {
    as_const(value).and_then(|word| word_as_u64(&word))
}

fn resolve_slot(value: &Abs) -> Option<StorageLocation> {
    match value {
        Abs::Const(word) => Some(StorageLocation::Direct(*word)),
        Abs::MappingSlot { base, order } => Some(StorageLocation::Mapping {
            base: *base,
            order: *order,
        }),
        _ => None,
    }
}

fn pop_stack(stack: &mut Vec<Abs>) -> Abs {
    stack.pop().unwrap_or(Abs::Unknown)
}

fn push_stack(stack: &mut Vec<Abs>, value: Abs) {
    if stack.len() < MAX_STACK {
        stack.push(value);
    }
}

fn facts_consistent(facts: &PathFacts) -> bool {
    let mut eq: BTreeMap<StorageLocation, [u8; 32]> = BTreeMap::new();
    let mut ne_zero: BTreeSet<StorageLocation> = BTreeSet::new();
    let mut field_eq: BTreeMap<(StorageLocation, u32, [u8; 32]), [u8; 32]> = BTreeMap::new();
    let mut field_ne_zero: BTreeSet<(StorageLocation, u32, [u8; 32])> = BTreeSet::new();
    for fact in facts {
        match fact {
            GuardFact::Eq { slot, value } => {
                if let Some(previous) = eq.get(slot) {
                    if previous != value {
                        return false;
                    }
                } else {
                    eq.insert(slot.clone(), *value);
                }
            }
            GuardFact::NeZero { slot } => {
                ne_zero.insert(slot.clone());
            }
            GuardFact::FieldEq {
                slot,
                shift,
                mask,
                value,
            } => {
                let key = (slot.clone(), *shift, *mask);
                if let Some(previous) = field_eq.get(&key) {
                    if previous != value {
                        return false;
                    }
                } else {
                    field_eq.insert(key, *value);
                }
            }
            GuardFact::FieldNeZero { slot, shift, mask } => {
                field_ne_zero.insert((slot.clone(), *shift, *mask));
            }
            GuardFact::CallerEqSlot { .. } | GuardFact::CallerEqConst(_) => {}
        }
    }
    for slot in ne_zero {
        if let Some(value) = eq.get(&slot)
            && word_is_zero(value)
        {
            return false;
        }
    }
    for key in field_ne_zero {
        if let Some(value) = field_eq.get(&key)
            && word_is_zero(value)
        {
            return false;
        }
    }
    true
}

fn add_facts(base: &PathFacts, adds: &[GuardFact]) -> Option<PathFacts> {
    if adds.is_empty() {
        return Some(base.clone());
    }
    let mut facts = base.clone();
    for fact in adds {
        facts.insert(fact.clone());
    }
    facts_consistent(&facts).then_some(facts)
}

fn collect_condition_facts(condition: &Abs, truth: bool, out: &mut Vec<GuardFact>) {
    match condition {
        Abs::IsZero(inner) => collect_result_zero_facts(inner, truth, out),
        Abs::Eq(a, b) => collect_eq_facts(a, b, truth, out),
        Abs::SLoad(slot) => {
            if truth {
                out.push(GuardFact::NeZero { slot: slot.clone() });
            } else {
                out.push(GuardFact::Eq {
                    slot: slot.clone(),
                    value: [0u8; 32],
                });
            }
        }
        Abs::SLoadBits { slot, shift, mask } => {
            if truth {
                out.push(GuardFact::FieldNeZero {
                    slot: slot.clone(),
                    shift: *shift,
                    mask: *mask,
                });
            } else {
                out.push(GuardFact::FieldEq {
                    slot: slot.clone(),
                    shift: *shift,
                    mask: *mask,
                    value: [0u8; 32],
                });
            }
        }
        _ => {}
    }
}

fn collect_result_zero_facts(expr: &Abs, want_zero: bool, out: &mut Vec<GuardFact>) {
    match expr {
        Abs::IsZero(inner) => collect_result_zero_facts(inner, !want_zero, out),
        Abs::Eq(a, b) => collect_eq_facts(a, b, !want_zero, out),
        Abs::SLoad(slot) => {
            if want_zero {
                out.push(GuardFact::Eq {
                    slot: slot.clone(),
                    value: [0u8; 32],
                });
            } else {
                out.push(GuardFact::NeZero { slot: slot.clone() });
            }
        }
        Abs::SLoadBits { slot, shift, mask } => {
            if want_zero {
                out.push(GuardFact::FieldEq {
                    slot: slot.clone(),
                    shift: *shift,
                    mask: *mask,
                    value: [0u8; 32],
                });
            } else {
                out.push(GuardFact::FieldNeZero {
                    slot: slot.clone(),
                    shift: *shift,
                    mask: *mask,
                });
            }
        }
        _ => {}
    }
}

fn collect_eq_facts(a: &Abs, b: &Abs, truth: bool, out: &mut Vec<GuardFact>) {
    match (a, b) {
        (Abs::SLoad(slot), Abs::Const(word)) | (Abs::Const(word), Abs::SLoad(slot)) => {
            if truth {
                out.push(GuardFact::Eq {
                    slot: slot.clone(),
                    value: *word,
                });
            } else if word_is_zero(word) {
                out.push(GuardFact::NeZero { slot: slot.clone() });
            }
        }
        (Abs::SLoadBits { slot, shift, mask }, Abs::Const(word))
        | (Abs::Const(word), Abs::SLoadBits { slot, shift, mask }) => {
            if truth {
                out.push(GuardFact::FieldEq {
                    slot: slot.clone(),
                    shift: *shift,
                    mask: *mask,
                    value: and_word(word, mask),
                });
            } else if word_is_zero(word) {
                out.push(GuardFact::FieldNeZero {
                    slot: slot.clone(),
                    shift: *shift,
                    mask: *mask,
                });
            }
        }
        (Abs::Caller, Abs::SLoad(slot)) | (Abs::SLoad(slot), Abs::Caller) => {
            if truth {
                out.push(GuardFact::CallerEqSlot { slot: slot.clone() });
            }
        }
        (Abs::Caller, Abs::Const(word)) | (Abs::Const(word), Abs::Caller)
            if truth && !word_is_zero(word) =>
        {
            out.push(GuardFact::CallerEqConst(*word));
        }
        _ => {}
    }
}

fn facts_guard_slot_zero(facts: &PathFacts, slot: &StorageLocation) -> bool {
    let target = slot.identity();
    facts.iter().any(|fact| match fact {
        GuardFact::Eq { slot: s, value } => s.identity() == target && word_is_zero(value),
        GuardFact::FieldEq { slot: s, value, .. } => s.identity() == target && word_is_zero(value),
        GuardFact::NeZero { .. }
        | GuardFact::FieldNeZero { .. }
        | GuardFact::CallerEqSlot { .. }
        | GuardFact::CallerEqConst(_) => false,
    })
}

fn facts_have_caller_auth(facts: &PathFacts) -> bool {
    facts.iter().any(|fact| {
        matches!(
            fact,
            GuardFact::CallerEqSlot { .. } | GuardFact::CallerEqConst(_)
        )
    })
}

fn facts_without_slot(facts: &PathFacts, slot: &StorageLocation) -> PathFacts {
    let target = slot.identity();
    facts
        .iter()
        .filter(|fact| match fact {
            GuardFact::Eq { slot: s, .. }
            | GuardFact::NeZero { slot: s }
            | GuardFact::FieldEq { slot: s, .. }
            | GuardFact::FieldNeZero { slot: s, .. }
            | GuardFact::CallerEqSlot { slot: s } => s.identity() != target,
            GuardFact::CallerEqConst(_) => true,
        })
        .cloned()
        .collect()
}

fn classify_bool_write(slot: &StorageLocation, value: &Abs) -> Option<u8> {
    match value {
        Abs::Const(word) => {
            let value = word_as_u64(word)?;
            (value <= 7).then_some(value as u8)
        }
        Abs::SLoadBits {
            slot: source,
            shift: 0,
            mask,
        } => {
            if source.identity() != slot.identity() {
                return None;
            }
            let fixed_mask = not_word(mask);
            let width = word_count_ones(&fixed_mask);
            if width == 0 || width > 8 {
                return None;
            }
            let low = word_lowest_bit(&fixed_mask)?;
            if word_run_mask(low, width) != fixed_mask {
                return None;
            }
            Some(0)
        }
        Abs::SlotUpdate {
            slot: source,
            retained_mask,
            set_bits,
        } => {
            if source.identity() != slot.identity() {
                return None;
            }
            let fixed_mask = not_word(retained_mask);
            let width = word_count_ones(&fixed_mask);
            if width == 0 || width > 8 {
                return None;
            }
            let low = word_lowest_bit(&fixed_mask)?;
            if word_run_mask(low, width) != fixed_mask {
                return None;
            }
            let fixed_bits = and_word(set_bits, &fixed_mask);
            if word_is_zero(&fixed_bits) {
                Some(0)
            } else if word_count_ones(&fixed_bits) == 1 && word_bit(&fixed_bits, low) {
                Some(1)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn hash_state(pc: usize, state: &AbsState) -> u64 {
    let mut hasher = DefaultHasher::new();
    pc.hash(&mut hasher);
    state.hash(&mut hasher);
    hasher.finish()
}

// ---------------------------------------------------------------------------
// Per-function bounded, reachable-only abstract interpreter
// ---------------------------------------------------------------------------

struct AnalysisBudget {
    states_left: usize,
}

impl AnalysisBudget {
    fn new() -> Self {
        Self {
            states_left: MAX_TOTAL_STATES,
        }
    }

    fn take(&mut self) -> bool {
        if self.states_left == 0 {
            false
        } else {
            self.states_left -= 1;
            true
        }
    }
}

fn analyze_function(
    selector: String,
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    budget: &mut AnalysisBudget,
) -> FunctionAnalysis {
    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut deletes = BTreeSet::new();
    let mut mutation_events = Vec::new();
    let mut state_checks: BTreeMap<StorageLocation, BTreeSet<u8>> = BTreeMap::new();
    let mut zero_checked_slots = BTreeSet::new();
    let mut state_writes = Vec::new();
    let mut bool_writes = Vec::new();
    let mut saw_reading = false;
    let mut saw_modifying = false;
    let mut bounded = false;

    let mut queue: VecDeque<(usize, AbsState)> = VecDeque::new();
    if cfg.blocks.contains_key(&entry_pc) {
        queue.push_back((
            entry_pc,
            AbsState {
                stack: Vec::new(),
                mem: BTreeMap::new(),
                facts: BTreeSet::new(),
            },
        ));
    }

    let mut visits: HashMap<(usize, u64), usize> = HashMap::new();
    let mut block_visits: HashMap<usize, usize> = HashMap::new();

    while let Some((block_pc, mut state)) = queue.pop_front() {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        if !budget.take() {
            bounded = true;
            break;
        }
        let key = (block_pc, hash_state(block_pc, &state));
        let visit_count = visits.entry(key).or_insert(0);
        if *visit_count >= MAX_VISITS_PER_STATE {
            continue;
        }
        *visit_count += 1;
        let block_count = block_visits.entry(block_pc).or_insert(0);
        if *block_count >= MAX_VISITS_PER_BLOCK {
            continue;
        }
        *block_count += 1;

        let mut jump_target: Option<Abs> = None;
        let mut jump_cond: Option<Abs> = None;

        for insn in &insns[block.insn_start..block.insn_end] {
            if insn.opcode.is_state_modifying {
                saw_modifying = true;
            }
            if insn.opcode.is_state_reading {
                saw_reading = true;
            }
            match insn.opcode.byte {
                0x5f => push_stack(&mut state.stack, Abs::Const([0u8; 32])),
                0x60..=0x7f => {
                    let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                    push_stack(&mut state.stack, Abs::Const(word));
                }
                0x80..=0x8f => {
                    let depth = (insn.opcode.byte - 0x80) as usize;
                    let value = if state.stack.len() > depth {
                        state.stack[state.stack.len() - 1 - depth].clone()
                    } else {
                        Abs::Unknown
                    };
                    push_stack(&mut state.stack, value);
                }
                0x90..=0x9f => {
                    let depth = (insn.opcode.byte - 0x90 + 1) as usize;
                    if state.stack.len() > depth {
                        let top = state.stack.len() - 1;
                        state.stack.swap(top, top - depth);
                    }
                }
                0x50 => {
                    let _ = pop_stack(&mut state.stack);
                }
                0x01 => {
                    let a = pop_stack(&mut state.stack);
                    let b = pop_stack(&mut state.stack);
                    match (&a, &b) {
                        (Abs::MappingSlot { base, order }, Abs::Const(_))
                        | (Abs::Const(_), Abs::MappingSlot { base, order }) => {
                            push_stack(
                                &mut state.stack,
                                Abs::MappingSlot {
                                    base: *base,
                                    order: *order,
                                },
                            );
                        }
                        _ => match (as_const(&a), as_const(&b)) {
                            (Some(x), Some(y)) => {
                                let result = match (word_as_u64(&x), word_as_u64(&y)) {
                                    (Some(xv), Some(yv)) => {
                                        Some(word_from_u64(xv.wrapping_add(yv)))
                                    }
                                    _ => None,
                                };
                                push_stack(
                                    &mut state.stack,
                                    result.map_or(Abs::Unknown, Abs::Const),
                                );
                            }
                            _ => push_stack(&mut state.stack, Abs::Unknown),
                        },
                    }
                }
                0x02..=0x0b | 0x10..=0x13 | 0x1a..=0x1b | 0x1d => {
                    let a = pop_stack(&mut state.stack);
                    let b = pop_stack(&mut state.stack);
                    let result = match (as_const(&a), as_const(&b)) {
                        (Some(x), Some(y)) => fold_binary_const(insn.opcode.byte, &x, &y)
                            .map_or(Abs::Unknown, Abs::Const),
                        _ => Abs::Unknown,
                    };
                    push_stack(&mut state.stack, result);
                }
                0x16 => {
                    let a = pop_stack(&mut state.stack);
                    let b = pop_stack(&mut state.stack);
                    let result = match (&a, &b) {
                        (Abs::Const(x), Abs::Const(y)) => Abs::Const(and_word(x, y)),
                        (Abs::SLoad(slot), Abs::Const(mask))
                        | (Abs::Const(mask), Abs::SLoad(slot)) => Abs::SLoadBits {
                            slot: slot.clone(),
                            shift: 0,
                            mask: *mask,
                        },
                        (Abs::SLoadBits { slot, shift, mask }, Abs::Const(operand))
                        | (Abs::Const(operand), Abs::SLoadBits { slot, shift, mask }) => {
                            Abs::SLoadBits {
                                slot: slot.clone(),
                                shift: *shift,
                                mask: and_word(mask, operand),
                            }
                        }
                        (
                            Abs::SlotUpdate {
                                slot,
                                retained_mask,
                                set_bits,
                            },
                            Abs::Const(operand),
                        )
                        | (
                            Abs::Const(operand),
                            Abs::SlotUpdate {
                                slot,
                                retained_mask,
                                set_bits,
                            },
                        ) => Abs::SlotUpdate {
                            slot: slot.clone(),
                            retained_mask: and_word(retained_mask, operand),
                            set_bits: and_word(set_bits, operand),
                        },
                        _ => Abs::Unknown,
                    };
                    push_stack(&mut state.stack, result);
                }
                0x17 => {
                    let a = pop_stack(&mut state.stack);
                    let b = pop_stack(&mut state.stack);
                    let result = match (&a, &b) {
                        (Abs::Const(x), Abs::Const(y)) => Abs::Const(or_word(x, y)),
                        (
                            Abs::SLoadBits {
                                slot,
                                shift: 0,
                                mask,
                            },
                            Abs::Const(bits),
                        )
                        | (
                            Abs::Const(bits),
                            Abs::SLoadBits {
                                slot,
                                shift: 0,
                                mask,
                            },
                        ) => Abs::SlotUpdate {
                            slot: slot.clone(),
                            retained_mask: *mask,
                            set_bits: *bits,
                        },
                        (
                            Abs::SlotUpdate {
                                slot,
                                retained_mask,
                                set_bits,
                            },
                            Abs::Const(bits),
                        )
                        | (
                            Abs::Const(bits),
                            Abs::SlotUpdate {
                                slot,
                                retained_mask,
                                set_bits,
                            },
                        ) => Abs::SlotUpdate {
                            slot: slot.clone(),
                            retained_mask: *retained_mask,
                            set_bits: or_word(set_bits, bits),
                        },
                        _ => Abs::Unknown,
                    };
                    push_stack(&mut state.stack, result);
                }
                0x1c => {
                    let a = pop_stack(&mut state.stack);
                    let b = pop_stack(&mut state.stack);
                    let result = match (&a, &b) {
                        (Abs::Const(x), Abs::Const(y)) => {
                            fold_binary_const(0x1c, x, y).map_or(Abs::Unknown, Abs::Const)
                        }
                        (Abs::Const(shift), Abs::SLoad(slot)) => match word_as_u64(shift) {
                            Some(value) if value < 256 => Abs::SLoadBits {
                                slot: slot.clone(),
                                shift: value as u32,
                                mask: [0xff; 32],
                            },
                            Some(_) => Abs::Const([0u8; 32]),
                            None => Abs::Unknown,
                        },
                        (
                            Abs::Const(shift),
                            Abs::SLoadBits {
                                slot,
                                shift: base,
                                mask,
                            },
                        ) => match word_as_u64(shift) {
                            Some(value) if u64::from(*base) + value < 256 => Abs::SLoadBits {
                                slot: slot.clone(),
                                shift: base + value as u32,
                                mask: shr_word(mask, value as u32),
                            },
                            Some(value) if u64::from(*base) + value < 512 => Abs::Const([0u8; 32]),
                            _ => Abs::Unknown,
                        },
                        _ => Abs::Unknown,
                    };
                    push_stack(&mut state.stack, result);
                }
                0x14 => {
                    let a = pop_stack(&mut state.stack);
                    let b = pop_stack(&mut state.stack);
                    let mut record_check = |sload: &Abs, constant: &Abs| {
                        if let (Abs::SLoad(location), Some(k)) = (sload, as_u64_value(constant))
                            && k <= 7
                        {
                            state_checks
                                .entry(location.clone())
                                .or_default()
                                .insert(k as u8);
                        }
                    };
                    record_check(&a, &b);
                    record_check(&b, &a);
                    let result = match (as_const(&a), as_const(&b)) {
                        (Some(x), Some(y)) => Abs::Const(word_from_u64(u64::from(x == y))),
                        _ => Abs::Eq(Box::new(a), Box::new(b)),
                    };
                    push_stack(&mut state.stack, result);
                }
                0x15 => {
                    let a = pop_stack(&mut state.stack);
                    if let Abs::SLoad(location) = &a {
                        zero_checked_slots.insert(location.clone());
                    }
                    let result = match as_const(&a) {
                        Some(word) => Abs::Const(word_from_u64(u64::from(word_is_zero(&word)))),
                        None => Abs::IsZero(Box::new(a)),
                    };
                    push_stack(&mut state.stack, result);
                }
                0x19 => {
                    let a = pop_stack(&mut state.stack);
                    let result = match as_const(&a) {
                        Some(word) => {
                            let mut out = [0u8; 32];
                            for (dst, src) in out.iter_mut().zip(word.iter()) {
                                *dst = !*src;
                            }
                            Abs::Const(out)
                        }
                        None => Abs::Unknown,
                    };
                    push_stack(&mut state.stack, result);
                }
                0x33 => push_stack(&mut state.stack, Abs::Caller),
                0x34 => push_stack(&mut state.stack, Abs::CallValue),
                0x35 => {
                    let offset = pop_stack(&mut state.stack);
                    let result = match as_u64_value(&offset) {
                        Some(off) => Abs::CallData(off),
                        None => Abs::Unknown,
                    };
                    push_stack(&mut state.stack, result);
                }
                0x20 => {
                    let offset = pop_stack(&mut state.stack);
                    let size = pop_stack(&mut state.stack);
                    let mapping =
                        if as_u64_value(&offset) == Some(0) && as_u64_value(&size) == Some(0x40) {
                            detect_mapping_slot(&state.mem)
                        } else {
                            None
                        };
                    let result = mapping.map_or(Abs::Unknown, |(base, order)| Abs::MappingSlot {
                        base,
                        order,
                    });
                    push_stack(&mut state.stack, result);
                }
                0x51 => {
                    let offset = pop_stack(&mut state.stack);
                    let result = match as_u64_value(&offset) {
                        Some(off) => state.mem.get(&off).cloned().unwrap_or(Abs::Unknown),
                        None => Abs::Unknown,
                    };
                    push_stack(&mut state.stack, result);
                }
                0x52 => {
                    let offset = pop_stack(&mut state.stack);
                    let value = pop_stack(&mut state.stack);
                    match as_u64_value(&offset) {
                        Some(off) if off <= 0x4000 && state.mem.len() < 128 => {
                            state.mem.insert(off, value);
                        }
                        Some(_) => {}
                        None => state.mem.clear(),
                    }
                }
                0x53 => {
                    let offset = pop_stack(&mut state.stack);
                    let _value = pop_stack(&mut state.stack);
                    if as_u64_value(&offset).is_none() {
                        state.mem.clear();
                    }
                }
                0x54 => {
                    let slot_expr = pop_stack(&mut state.stack);
                    let result = match resolve_slot(&slot_expr) {
                        Some(location) => {
                            reads.insert(location.clone());
                            mutation_events.push(MutationEvent::Storage {
                                pc: insn.pc,
                                kind: AccessKind::Read,
                                location: location.clone(),
                                facts: state.facts.clone(),
                            });
                            Abs::SLoad(location)
                        }
                        None => Abs::Unknown,
                    };
                    push_stack(&mut state.stack, result);
                }
                0x55 => {
                    let slot_expr = pop_stack(&mut state.stack);
                    let value_expr = pop_stack(&mut state.stack);
                    if let Some(location) = resolve_slot(&slot_expr) {
                        let value_const = as_const(&value_expr);
                        let kind = if value_const.is_some_and(|w| word_is_zero(&w)) {
                            AccessKind::Delete
                        } else {
                            AccessKind::Write
                        };
                        match kind {
                            AccessKind::Delete => {
                                deletes.insert(location.clone());
                            }
                            AccessKind::Write => {
                                writes.insert(location.clone());
                            }
                            AccessKind::Read => {}
                        }
                        mutation_events.push(MutationEvent::Storage {
                            pc: insn.pc,
                            kind,
                            location: location.clone(),
                            facts: state.facts.clone(),
                        });
                        if let (StorageLocation::Direct(_), Some(word)) = (&location, value_const)
                            && let Some(k) = word_as_u64(&word)
                            && k <= 7
                        {
                            state_writes.push(StateWrite {
                                slot: location.clone(),
                                value: k as u8,
                                facts: state.facts.clone(),
                            });
                        }
                        if matches!(location, StorageLocation::Direct(_))
                            && let Some(value) = classify_bool_write(&location, &value_expr)
                        {
                            bool_writes.push(BoolWrite {
                                slot: location.clone(),
                                value,
                            });
                        }
                        // The write changes the slot, so any value/field fact about it no longer
                        // holds on later instructions along this path.
                        state.facts = facts_without_slot(&state.facts, &location);
                    }
                }
                0x5c => {
                    let _slot = pop_stack(&mut state.stack);
                    push_stack(&mut state.stack, Abs::Unknown);
                }
                0x5d => {
                    let _slot = pop_stack(&mut state.stack);
                    let _value = pop_stack(&mut state.stack);
                }
                0x56 => {
                    jump_target = Some(pop_stack(&mut state.stack));
                }
                0x57 => {
                    jump_target = Some(pop_stack(&mut state.stack));
                    jump_cond = Some(pop_stack(&mut state.stack));
                }
                0xf1 | 0xf2 => {
                    let _gas = pop_stack(&mut state.stack);
                    let _to = pop_stack(&mut state.stack);
                    let _value = pop_stack(&mut state.stack);
                    for _ in 0..4 {
                        let _ = pop_stack(&mut state.stack);
                    }
                    mutation_events.push(MutationEvent::ExternalCall {
                        pc: insn.pc,
                        facts: state.facts.clone(),
                    });
                    push_stack(&mut state.stack, Abs::Unknown);
                }
                0xf4 => {
                    for _ in 0..6 {
                        let _ = pop_stack(&mut state.stack);
                    }
                    mutation_events.push(MutationEvent::ExternalCall {
                        pc: insn.pc,
                        facts: state.facts.clone(),
                    });
                    push_stack(&mut state.stack, Abs::Unknown);
                }
                0xfa => {
                    for _ in 0..6 {
                        let _ = pop_stack(&mut state.stack);
                    }
                    push_stack(&mut state.stack, Abs::Unknown);
                }
                0xf0 => {
                    for _ in 0..3 {
                        let _ = pop_stack(&mut state.stack);
                    }
                    mutation_events.push(MutationEvent::ExternalCall {
                        pc: insn.pc,
                        facts: state.facts.clone(),
                    });
                    push_stack(&mut state.stack, Abs::Unknown);
                }
                0xf5 => {
                    for _ in 0..4 {
                        let _ = pop_stack(&mut state.stack);
                    }
                    mutation_events.push(MutationEvent::ExternalCall {
                        pc: insn.pc,
                        facts: state.facts.clone(),
                    });
                    push_stack(&mut state.stack, Abs::Unknown);
                }
                0xff => {
                    let _ = pop_stack(&mut state.stack);
                    mutation_events.push(MutationEvent::ExternalCall {
                        pc: insn.pc,
                        facts: state.facts.clone(),
                    });
                }
                0x00 | 0xf3 | 0xfd | 0xfe => {}
                _ => {
                    for _ in 0..insn.opcode.inputs {
                        let _ = pop_stack(&mut state.stack);
                    }
                    for _ in 0..insn.opcode.outputs {
                        push_stack(&mut state.stack, Abs::Unknown);
                    }
                }
            }
        }

        let last_byte = insns[block.insn_end - 1].opcode.byte;
        match last_byte {
            0x56 => {
                let target = jump_target
                    .as_ref()
                    .and_then(as_u64_value)
                    .and_then(|value| usize::try_from(value).ok())
                    .filter(|target| cfg.valid_jumpdests.contains(target));
                if let Some(target) = target {
                    queue.push_back((target, state));
                } else {
                    for edge in &block.edges {
                        if cfg.blocks.contains_key(&edge.target_pc) {
                            queue.push_back((edge.target_pc, state.clone()));
                        }
                    }
                }
            }
            0x57 => {
                let true_pc = jump_target
                    .as_ref()
                    .and_then(as_u64_value)
                    .and_then(|value| usize::try_from(value).ok())
                    .filter(|target| cfg.valid_jumpdests.contains(target))
                    .or_else(|| {
                        block
                            .edges
                            .iter()
                            .find(|edge| edge.kind == EdgeKind::ConditionalJumpTrue)
                            .map(|edge| edge.target_pc)
                    });
                let false_pc = block
                    .edges
                    .iter()
                    .find(|edge| edge.kind == EdgeKind::ConditionalJumpFalse)
                    .map(|edge| edge.target_pc);
                let cond = jump_cond.unwrap_or(Abs::Unknown);
                let folded = as_u64_value(&cond);
                if folded != Some(0) {
                    let mut adds = Vec::new();
                    if folded.is_none() {
                        collect_condition_facts(&cond, true, &mut adds);
                    }
                    if let Some(next_facts) = add_facts(&state.facts, &adds)
                        && let Some(target) = true_pc
                    {
                        let mut next_state = state.clone();
                        next_state.facts = next_facts;
                        queue.push_back((target, next_state));
                    }
                }
                if folded.is_none() || folded == Some(0) {
                    let mut adds = Vec::new();
                    if folded.is_none() {
                        collect_condition_facts(&cond, false, &mut adds);
                    }
                    if let Some(next_facts) = add_facts(&state.facts, &adds)
                        && let Some(target) = false_pc
                    {
                        let mut next_state = state;
                        next_state.facts = next_facts;
                        queue.push_back((target, next_state));
                    }
                }
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
            _ => {
                for edge in &block.edges {
                    if cfg.blocks.contains_key(&edge.target_pc) {
                        queue.push_back((edge.target_pc, state.clone()));
                    }
                }
            }
        }
    }

    let mutability = if saw_modifying {
        EffectiveMutability::Mutating
    } else if saw_reading {
        EffectiveMutability::View
    } else {
        EffectiveMutability::Pure
    };

    // Keep only storage mutations (reads are already reflected by mutation_events? No: keep
    // storage mutation events separate from read events so guard coverage is unambiguous).
    mutation_events.retain(|event| match event {
        MutationEvent::Storage { kind, .. } => *kind != AccessKind::Read,
        MutationEvent::ExternalCall { .. } => true,
    });

    FunctionAnalysis {
        selector,
        entry_pc,
        mutability,
        reads,
        writes,
        deletes,
        mutation_events,
        state_checks,
        zero_checked_slots,
        state_writes,
        bool_writes,
        bounded,
    }
}

fn detect_mapping_slot(mem: &BTreeMap<u64, Abs>) -> Option<([u8; 32], MappingOrder)> {
    let first = mem.get(&0);
    let second = mem.get(&0x20);
    let first_const = first.and_then(as_const);
    let second_const = second.and_then(as_const);
    match (first_const, second_const) {
        (Some(base), None) => Some((base, MappingOrder::Vyper)),
        (None, Some(base)) => Some((base, MappingOrder::Solidity)),
        (Some(_), Some(base)) => Some((base, MappingOrder::Solidity)),
        (None, None) => None,
    }
}

fn fold_binary_const(opcode: u8, top: &[u8; 32], second: &[u8; 32]) -> Option<[u8; 32]> {
    let x = word_as_u64(top)?;
    let y = word_as_u64(second)?;
    let value = match opcode {
        0x02 => x.wrapping_mul(y),
        0x03 => x.wrapping_sub(y),
        0x04 => x.checked_div(y).unwrap_or(0),
        0x06 => x.checked_rem(y).unwrap_or(0),
        0x10 => u64::from(y < x),
        0x11 => u64::from(y > x),
        0x12 => u64::from((x as i64) < (y as i64)),
        0x13 => u64::from((x as i64) > (y as i64)),
        0x16 => x & y,
        0x17 => x | y,
        0x18 => x ^ y,
        0x1b => {
            if x >= 64 {
                0
            } else {
                y.wrapping_shl(x as u32)
            }
        }
        0x1c => {
            if x >= 64 {
                0
            } else {
                y.wrapping_shr(x as u32)
            }
        }
        0x1d => {
            if x >= 64 {
                if (y as i64) < 0 { u64::MAX } else { 0 }
            } else {
                ((y as i64).wrapping_shr(x as u32)) as u64
            }
        }
        0x1e => u64::from(x == 0).leading_zeros() as u64,
        _ => return None,
    };
    Some(word_from_u64(value))
}

// ---------------------------------------------------------------------------
// Findings: pause coverage, FSM, dead storage
// ---------------------------------------------------------------------------

fn is_exempt_exit_selector(selector: &str) -> bool {
    matches!(selector, SEL_PAUSE | SEL_EMERGENCY_WITHDRAW | SEL_UNPAUSE)
}

fn is_guardable_mutation(event: &MutationEvent, pause_slot: &StorageLocation) -> bool {
    match event {
        MutationEvent::Storage { location, .. } => location.identity() != pause_slot.identity(),
        MutationEvent::ExternalCall { .. } => true,
    }
}

fn mutation_guarded(event: &MutationEvent, pause_slot: &StorageLocation) -> bool {
    facts_guard_slot_zero(event.facts(), pause_slot)
}

fn function_fully_guarded(function: &FunctionAnalysis, pause_slot: &StorageLocation) -> bool {
    let mut saw_guardable = false;
    for event in &function.mutation_events {
        if is_guardable_mutation(event, pause_slot) {
            saw_guardable = true;
            if !mutation_guarded(event, pause_slot) {
                return false;
            }
        }
    }
    saw_guardable
}

fn function_owner_guarded(function: &FunctionAnalysis, pause_slot: &StorageLocation) -> bool {
    let mut saw_guardable = false;
    for event in &function.mutation_events {
        if is_guardable_mutation(event, pause_slot) {
            saw_guardable = true;
            if !facts_have_caller_auth(event.facts()) {
                return false;
            }
        }
    }
    saw_guardable
}

fn self_restoring_slots(functions: &[FunctionAnalysis]) -> BTreeSet<StorageLocation> {
    let mut slots = BTreeSet::new();
    for function in functions {
        let mut per_function: BTreeMap<StorageLocation, BTreeSet<u8>> = BTreeMap::new();
        for write in &function.bool_writes {
            if matches!(write.slot, StorageLocation::Direct(_)) {
                per_function
                    .entry(write.slot.clone())
                    .or_default()
                    .insert(write.value);
            }
        }
        for (slot, values) in per_function {
            if values.contains(&0) && values.contains(&1) {
                slots.insert(slot);
            }
        }
    }
    slots
}

fn detect_active_pause_slot(functions: &[FunctionAnalysis]) -> Option<StorageLocation> {
    let self_restoring = self_restoring_slots(functions);
    let mut writes_by_slot: BTreeMap<StorageLocation, BTreeSet<u8>> = BTreeMap::new();
    for function in functions {
        for write in &function.bool_writes {
            if matches!(write.slot, StorageLocation::Direct(_)) {
                writes_by_slot
                    .entry(write.slot.clone())
                    .or_default()
                    .insert(write.value);
            }
        }
    }
    let mut candidates: Vec<(usize, StorageLocation)> = Vec::new();
    for (slot, values) in writes_by_slot {
        if self_restoring.contains(&slot) {
            continue;
        }
        if values.contains(&0) && values.contains(&1) {
            let guarded_count = functions
                .iter()
                .filter(|function| function_fully_guarded(function, &slot))
                .count();
            if guarded_count >= 2 {
                candidates.push((guarded_count, slot));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().next().map(|(_, slot)| slot)
}

fn pause_guard_findings(
    functions: &[FunctionAnalysis],
    active_pause_slot: Option<&StorageLocation>,
) -> Vec<Finding> {
    let Some(pause_slot) = active_pause_slot else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for function in functions {
        if is_exempt_exit_selector(&function.selector)
            || function_owner_guarded(function, pause_slot)
        {
            continue;
        }
        let guardable: Vec<&MutationEvent> = function
            .mutation_events
            .iter()
            .filter(|event| is_guardable_mutation(event, pause_slot))
            .collect();
        if guardable.is_empty() {
            continue;
        }
        let mut unguarded_pcs: BTreeSet<usize> = BTreeSet::new();
        for event in &guardable {
            if !mutation_guarded(event, pause_slot) {
                unguarded_pcs.insert(event.pc());
            }
        }
        if !unguarded_pcs.is_empty() {
            let pcs = unguarded_pcs
                .iter()
                .map(|pc| format!("0x{pc:x}"))
                .collect::<Vec<_>>()
                .join(",");
            findings.push(Finding {
                kind: FindingKind::PauseGuardCoverageGap,
                severity: Severity::High,
                selector: Some(function.selector.clone()),
                slot: Some(pause_slot.display()),
                state: None,
                detail: format!(
                    "{} state-mutating operation(s) lack a dominating whenNotPaused guard at pc {pcs}",
                    unguarded_pcs.len()
                ),
            });
        }
    }
    findings
}

fn build_fsm(
    functions: &[FunctionAnalysis],
    active_pause_slot: Option<&StorageLocation>,
) -> (Vec<FsmSummary>, Vec<Finding>) {
    let zero = [0u8; 32];
    let one = word_from_u64(1);

    let mut eq_checks: BTreeMap<StorageLocation, BTreeSet<u8>> = BTreeMap::new();
    let mut zero_checked_slots: BTreeSet<StorageLocation> = BTreeSet::new();
    let mut raw_writes: Vec<(String, StorageLocation, u8, PathFacts)> = Vec::new();
    let mut values_by_slot: BTreeMap<StorageLocation, BTreeSet<u8>> = BTreeMap::new();
    let mut writes_by_slot_words: BTreeMap<StorageLocation, BTreeSet<[u8; 32]>> = BTreeMap::new();
    let mut pause_written_slots: BTreeSet<StorageLocation> = BTreeSet::new();
    let self_restoring = self_restoring_slots(functions);

    for function in functions {
        for (slot, states) in &function.state_checks {
            if matches!(slot, StorageLocation::Direct(_)) && !states.is_empty() {
                eq_checks
                    .entry(slot.clone())
                    .or_default()
                    .extend(states.iter().copied());
            }
        }
        for slot in &function.zero_checked_slots {
            if matches!(slot, StorageLocation::Direct(_)) {
                zero_checked_slots.insert(slot.clone());
            }
        }
        for write in &function.state_writes {
            if !matches!(write.slot, StorageLocation::Direct(_)) {
                continue;
            }
            raw_writes.push((
                function.selector.clone(),
                write.slot.clone(),
                write.value,
                write.facts.clone(),
            ));
            values_by_slot
                .entry(write.slot.clone())
                .or_default()
                .insert(write.value);
            writes_by_slot_words
                .entry(write.slot.clone())
                .or_default()
                .insert(word_from_u64(u64::from(write.value)));
            if write.value == 1
                && function.selector == SEL_PAUSE
                && word_from_u64(u64::from(write.value)) == one
            {
                pause_written_slots.insert(write.slot.clone());
            }
        }
    }

    let mut pause_like_slots: BTreeSet<StorageLocation> = pause_written_slots.clone();
    if let Some(slot) = active_pause_slot {
        pause_like_slots.insert(slot.clone());
    }
    for (slot, words) in &writes_by_slot_words {
        if words.contains(&one) && words.contains(&zero) && !self_restoring.contains(slot) {
            pause_like_slots.insert(slot.clone());
        }
    }

    let mut fsm_slots: BTreeSet<StorageLocation> = BTreeSet::new();
    for slot in values_by_slot.keys() {
        if matches!(slot, StorageLocation::Direct(_))
            && (eq_checks.get(slot).is_some_and(|states| !states.is_empty())
                || pause_like_slots.contains(slot)
                || zero_checked_slots.contains(slot))
        {
            fsm_slots.insert(slot.clone());
        }
    }

    let mut summaries = Vec::new();
    let mut findings = Vec::new();

    for slot in &fsm_slots {
        let mut declared: BTreeSet<u8> = BTreeSet::new();
        declared.insert(0);
        if let Some(states) = values_by_slot.get(slot) {
            declared.extend(states.iter().copied());
        }
        if let Some(states) = eq_checks.get(slot) {
            declared.extend(states.iter().copied());
        }
        if zero_checked_slots.contains(slot) {
            declared.insert(0);
        }

        let mut raw_transitions: Vec<(Option<u8>, u8, String)> = Vec::new();
        for (selector, write_slot, value, facts) in &raw_writes {
            if write_slot != slot {
                continue;
            }
            let mut from_states: BTreeSet<u8> = BTreeSet::new();
            for fact in facts {
                if let GuardFact::Eq {
                    slot: fact_slot,
                    value: fact_value,
                } = fact
                    && fact_slot.identity() == slot.identity()
                    && let Some(state) = word_as_u64(fact_value)
                    && state <= 7
                {
                    from_states.insert(state as u8);
                }
            }
            if from_states.is_empty() {
                raw_transitions.push((None, *value, selector.clone()));
            } else {
                for from in from_states {
                    raw_transitions.push((Some(from), *value, selector.clone()));
                }
            }
        }

        let mut transitions: BTreeSet<(u8, u8, String)> = BTreeSet::new();
        for (from, to, selector) in &raw_transitions {
            match from {
                Some(from_state) => {
                    transitions.insert((*from_state, *to, selector.clone()));
                }
                None => {
                    for state in &declared {
                        transitions.insert((*state, *to, selector.clone()));
                    }
                }
            }
        }

        let mut reachable: BTreeSet<u8> = BTreeSet::new();
        let mut queue: VecDeque<u8> = VecDeque::new();
        reachable.insert(0);
        queue.push_back(0);
        while let Some(state) = queue.pop_front() {
            for (from, to, _) in &transitions {
                if *from == state && reachable.insert(*to) {
                    queue.push_back(*to);
                }
            }
        }

        for state in &declared {
            if *state > 0 && !reachable.contains(state) {
                findings.push(Finding {
                    kind: FindingKind::IrreversibleOrUnreachableFsmState,
                    severity: Severity::Medium,
                    selector: None,
                    slot: Some(slot.display()),
                    state: Some(*state),
                    detail: format!(
                        "declared FSM state {} on slot {} is unreachable from initial state 0",
                        state,
                        slot.display()
                    ),
                });
            }
        }

        if pause_like_slots.contains(slot)
            && raw_writes.iter().any(|(selector, write_slot, value, _)| {
                selector == SEL_PAUSE && write_slot == slot && *value == 1
            })
            && !transitions
                .iter()
                .any(|(from, to, _)| *from == 1 && *to == 0)
        {
            findings.push(Finding {
                kind: FindingKind::IrreversibleOrUnreachableFsmState,
                severity: Severity::Medium,
                selector: Some(SEL_PAUSE.to_string()),
                slot: Some(slot.display()),
                state: Some(1),
                detail: format!(
                    "one-way pause on slot {}: pause() sets state 1 with no unpause transition back to 0",
                    slot.display()
                ),
            });
        }

        summaries.push(FsmSummary {
            slot: slot.display(),
            declared_states: declared.into_iter().collect(),
            transitions: transitions
                .into_iter()
                .map(|(from, to, selector)| FsmTransition { from, to, selector })
                .collect(),
        });
    }

    (summaries, findings)
}

fn dead_storage_findings(functions: &[FunctionAnalysis]) -> Vec<Finding> {
    let mut all_reads: BTreeSet<StorageIdentity> = BTreeSet::new();
    let mut written_by: BTreeMap<StorageIdentity, BTreeSet<String>> = BTreeMap::new();
    for function in functions {
        for location in &function.reads {
            all_reads.insert(location.identity());
        }
        for location in function.writes.iter().chain(function.deletes.iter()) {
            written_by
                .entry(location.identity())
                .or_default()
                .insert(function.selector.clone());
        }
    }
    let mut findings = Vec::new();
    for (identity, writers) in written_by {
        if !all_reads.contains(&identity) {
            findings.push(Finding {
                kind: FindingKind::WriteOnlyDeadStorageSlot,
                severity: Severity::Low,
                selector: None,
                slot: Some(identity.display()),
                state: None,
                detail: format!(
                    "storage slot {} is written by [{}] but never read via SLOAD in reachable bytecode",
                    identity.display(),
                    writers.into_iter().collect::<Vec<_>>().join(",")
                ),
            });
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Interference matrix, JSON and DOT export
// ---------------------------------------------------------------------------

fn identities_of(locations: &BTreeSet<StorageLocation>) -> BTreeSet<StorageIdentity> {
    locations.iter().map(StorageLocation::identity).collect()
}

fn build_report(
    mut functions: Vec<FunctionAnalysis>,
    active_pause_slot: Option<&StorageLocation>,
) -> ResearchReport {
    functions.sort_by(|a, b| a.selector.cmp(&b.selector));

    let mut findings = pause_guard_findings(&functions, active_pause_slot);
    let (fsm_summaries, fsm_findings) = build_fsm(&functions, active_pause_slot);
    findings.extend(fsm_findings);
    findings.extend(dead_storage_findings(&functions));
    findings.sort();
    findings.dedup();

    let mut rows = Vec::new();
    let mut read_sets = Vec::new();
    let mut mutated_sets = Vec::new();
    for function in &functions {
        let reads: Vec<String> = function
            .reads
            .iter()
            .map(StorageLocation::display)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let writes: Vec<String> = function
            .writes
            .iter()
            .map(StorageLocation::display)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let deletes: Vec<String> = function
            .deletes
            .iter()
            .map(StorageLocation::display)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        rows.push(FunctionMatrixRow {
            selector: function.selector.clone(),
            entry_pc: function.entry_pc,
            mutability: function.mutability,
            reads,
            writes,
            deletes,
            bounded: function.bounded,
        });
        read_sets.push(identities_of(&function.reads));
        let mut mutated = identities_of(&function.writes);
        mutated.extend(identities_of(&function.deletes));
        mutated_sets.push(mutated);
    }

    let count = functions.len();
    let mut cells = vec![
        vec![
            InterferenceCell {
                write_write: false,
                read_write: false,
            };
            count
        ];
        count
    ];
    let mut conflicts = Vec::new();
    for i in 0..count {
        for j in (i + 1)..count {
            let shared_writes: Vec<String> = mutated_sets[i]
                .intersection(&mutated_sets[j])
                .map(StorageIdentity::display)
                .collect();
            let mut read_write_ids: BTreeSet<StorageIdentity> = BTreeSet::new();
            for id in read_sets[i].intersection(&mutated_sets[j]) {
                read_write_ids.insert(*id);
            }
            for id in mutated_sets[i].intersection(&read_sets[j]) {
                read_write_ids.insert(*id);
            }
            let read_write_slots: Vec<String> = read_write_ids
                .iter()
                .map(StorageIdentity::display)
                .collect();
            let write_write = !shared_writes.is_empty();
            let read_write = !read_write_slots.is_empty();
            if write_write || read_write {
                cells[i][j] = InterferenceCell {
                    write_write,
                    read_write,
                };
                cells[j][i] = InterferenceCell {
                    write_write,
                    read_write,
                };
                conflicts.push(ConflictPair {
                    a: functions[i].selector.clone(),
                    b: functions[j].selector.clone(),
                    write_write,
                    read_write,
                    shared_writes,
                    read_write_slots,
                });
            }
        }
    }

    let matrix = InterferenceMatrix {
        functions: functions
            .iter()
            .map(|function| function.selector.clone())
            .collect(),
        cells,
    };

    ResearchReport {
        functions: rows,
        matrix,
        conflicts,
        fsm: fsm_summaries,
        findings,
    }
}

fn escape_dot_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn render_dot(functions: &[FunctionMatrixRow], conflicts: &[ConflictPair]) -> String {
    let mut out = String::new();
    out.push_str("digraph storage_interference {\n");
    out.push_str("  rankdir=LR;\n");
    out.push_str("  node [shape=box];\n");
    for function in functions {
        let escaped = escape_dot_label(&function.selector);
        out.push_str(&format!("  \"{escaped}\" [label=\"{escaped}\"];\n"));
    }
    for conflict in conflicts {
        let mut labels = Vec::new();
        if conflict.write_write {
            labels.push("WriteWrite");
        }
        if conflict.read_write {
            labels.push("ReadWrite");
        }
        let a = escape_dot_label(&conflict.a);
        let b = escape_dot_label(&conflict.b);
        out.push_str(&format!(
            "  \"{a}\" -> \"{b}\" [label=\"{}\"];\n",
            labels.join("/")
        ));
    }
    out.push_str("}\n");
    out
}

fn analyze_contract(raw: &[u8]) -> ResearchReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw);
    let mut budget = AnalysisBudget::new();
    let mut functions = Vec::new();
    for entry in &analysis.dispatch.functions {
        functions.push(analyze_function(
            entry.selector.clone(),
            entry.entry_pc,
            &insns,
            &cfg,
            &mut budget,
        ));
    }
    let active_pause_slot = detect_active_pause_slot(&functions);
    build_report(functions, active_pause_slot.as_ref())
}

// ---------------------------------------------------------------------------
// Bytecode assembler + contract fixture helpers
// ---------------------------------------------------------------------------

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256_hex(signature.as_bytes());
    let hex_part = hash.strip_prefix("0x").unwrap_or(&hash);
    let bytes = hex::decode(&hex_part[..8]).unwrap_or_default();
    let mut selector = [0u8; 4];
    if bytes.len() == 4 {
        selector.copy_from_slice(&bytes);
    }
    selector
}

fn selector_string(signature: &str) -> String {
    format!("0x{}", hex::encode(selector_of(signature)))
}

struct Asm {
    bytes: Vec<u8>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn new_label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    fn bind(&mut self, label: usize) {
        self.labels[label] = Some(self.bytes.len());
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    fn op(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn push_u8(&mut self, value: u8) {
        self.op(0x60);
        self.op(value);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push_word(&mut self, word: [u8; 32]) {
        if word_is_zero(&word) {
            self.push0();
            return;
        }
        let first = word.iter().position(|&b| b != 0).unwrap_or(32);
        let bytes = &word[first..];
        self.op(0x5f + bytes.len() as u8);
        self.emit(bytes);
    }

    fn push_u64(&mut self, value: u64) {
        self.push_word(word_from_u64(value));
    }

    fn push_u32(&mut self, value: u32) {
        self.op(0x63);
        self.emit(&value.to_be_bytes());
    }

    fn push_label(&mut self, label: usize) {
        self.op(0x61);
        let offset = self.bytes.len();
        self.bytes.extend_from_slice(&[0, 0]);
        self.fixups.push((offset, label));
    }

    fn jump(&mut self, label: usize) {
        self.push_label(label);
        self.op(0x56);
    }

    fn finish(mut self) -> Vec<u8> {
        for (offset, label) in self.fixups {
            let target = self.labels[label].unwrap_or(0) as u16;
            let bytes = target.to_be_bytes();
            self.bytes[offset] = bytes[0];
            self.bytes[offset + 1] = bytes[1];
        }
        self.bytes
    }
}

type BodyFn = Box<dyn FnOnce(&mut Asm)>;

fn body_fn<F>(f: F) -> BodyFn
where
    F: FnOnce(&mut Asm) + 'static,
{
    Box::new(f)
}

fn build_contract(entries: Vec<(&str, BodyFn)>) -> Vec<u8> {
    let selectors: Vec<[u8; 4]> = entries.iter().map(|(sig, _)| selector_of(sig)).collect();
    let mut asm = Asm::new();
    let revert = asm.new_label();
    let body_labels: Vec<usize> = entries.iter().map(|_| asm.new_label()).collect();

    // Standard Solidity-style selector dispatcher.
    asm.op(0x36); // CALLDATASIZE
    asm.push_u8(0x04);
    asm.op(0x10); // LT
    asm.push_label(revert);
    asm.op(0x57); // JUMPI
    asm.push0();
    asm.op(0x35); // CALLDATALOAD
    asm.push_u8(0xe0);
    asm.op(0x1c); // SHR

    for (selector, &body) in selectors.iter().zip(body_labels.iter()) {
        asm.op(0x80); // DUP1
        asm.push_u32(u32::from_be_bytes(*selector));
        asm.op(0x14); // EQ
        asm.push_label(body);
        asm.op(0x57); // JUMPI
    }
    asm.jump(revert);
    asm.bind(revert);
    asm.op(0x5b);
    asm.push0();
    asm.push0();
    asm.op(0xfd);

    for ((_, body), &label) in entries.into_iter().zip(body_labels.iter()) {
        asm.bind(label);
        asm.op(0x5b);
        body(&mut asm);
    }
    asm.finish()
}

fn end_stop(asm: &mut Asm) {
    asm.op(0x00);
}

fn emit_sload(asm: &mut Asm, slot: u8) {
    asm.push_u8(slot);
    asm.op(0x54);
}

fn emit_sstore(asm: &mut Asm, slot: u8, value: u8) {
    asm.push_u64(u64::from(value));
    asm.push_u8(slot);
    asm.op(0x55);
}

fn emit_sstore_calldata(asm: &mut Asm, slot: u8, calldata_offset: u8) {
    asm.push_u8(calldata_offset);
    asm.op(0x35);
    asm.push_u8(slot);
    asm.op(0x55);
}

fn emit_tstore(asm: &mut Asm, slot: u8, value: u8) {
    asm.push_u64(u64::from(value));
    asm.push_u8(slot);
    asm.op(0x5d);
}

fn emit_tload_pop(asm: &mut Asm, slot: u8) {
    asm.push_u8(slot);
    asm.op(0x5c);
    asm.op(0x50);
}

fn emit_when_not_paused(asm: &mut Asm, pause_slot: u8) {
    let ok = asm.new_label();
    emit_sload(asm, pause_slot);
    asm.op(0x15); // ISZERO
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_when_not_paused_eq(asm: &mut Asm, pause_slot: u8) {
    let ok = asm.new_label();
    emit_sload(asm, pause_slot);
    asm.push0();
    asm.op(0x14); // EQ
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_inverted_pause_guard(asm: &mut Asm, pause_slot: u8) {
    let ok = asm.new_label();
    emit_sload(asm, pause_slot);
    asm.push_u8(1);
    asm.op(0x14); // SLOAD(pause) == 1 -> continue (inverted!)
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_require_eq(asm: &mut Asm, slot: u8, value: u8) {
    let ok = asm.new_label();
    emit_sload(asm, slot);
    asm.push_u64(u64::from(value));
    asm.op(0x14);
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_key(asm: &mut Asm, key_caller: bool) {
    if key_caller {
        asm.op(0x33); // CALLER
    } else {
        asm.push_u8(0x04);
        asm.op(0x35); // CALLDATALOAD(4)
    }
}

fn emit_mapping_hash(asm: &mut Asm, base_slot: u8, order: MappingOrder, key_caller: bool) {
    match order {
        MappingOrder::Solidity => {
            emit_key(asm, key_caller);
            asm.push0();
            asm.op(0x52); // mem[0x00] = key
            asm.push_u8(base_slot);
            asm.push_u8(0x20);
            asm.op(0x52); // mem[0x20] = base
        }
        MappingOrder::Vyper => {
            asm.push_u8(base_slot);
            asm.push0();
            asm.op(0x52); // mem[0x00] = base
            emit_key(asm, key_caller);
            asm.push_u8(0x20);
            asm.op(0x52); // mem[0x20] = key
        }
    }
    asm.push_u8(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256(0x00, 0x40)
}

fn emit_mapping_read(asm: &mut Asm, base_slot: u8, order: MappingOrder, key_caller: bool) {
    emit_mapping_hash(asm, base_slot, order, key_caller);
    asm.op(0x54); // SLOAD
    asm.op(0x50); // POP
}

fn emit_mapping_write_const(
    asm: &mut Asm,
    base_slot: u8,
    order: MappingOrder,
    key_caller: bool,
    value: u8,
) {
    emit_mapping_hash(asm, base_slot, order, key_caller);
    asm.push_u64(u64::from(value));
    asm.op(0x90); // SWAP1 -> [value, slot]
    asm.op(0x55); // SSTORE
}

fn emit_mapping_write_calldata(
    asm: &mut Asm,
    base_slot: u8,
    order: MappingOrder,
    key_caller: bool,
    calldata_offset: u8,
) {
    emit_mapping_hash(asm, base_slot, order, key_caller);
    asm.push_u8(calldata_offset);
    asm.op(0x35);
    asm.op(0x90);
    asm.op(0x55);
}

fn emit_empty_call(asm: &mut Asm) {
    for _ in 0..6 {
        asm.push0();
    }
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP success
}

fn emit_empty_staticcall(asm: &mut Asm) {
    for _ in 0..5 {
        asm.push0();
    }
    asm.op(0x5a); // GAS
    asm.op(0xfa); // STATICCALL
    asm.op(0x50); // POP success
}

fn emit_sstore_word(asm: &mut Asm, slot_word: [u8; 32], value: u8) {
    asm.push_u64(u64::from(value));
    asm.push_word(slot_word);
    asm.op(0x55);
}

fn emit_sload_word(asm: &mut Asm, slot_word: [u8; 32]) {
    asm.push_word(slot_word);
    asm.op(0x54);
    asm.op(0x50);
}

fn emit_when_not_paused_packed_low_byte(asm: &mut Asm, pause_slot: u8) {
    let ok = asm.new_label();
    emit_sload(asm, pause_slot);
    asm.push_u8(0xff);
    asm.op(0x16); // AND
    asm.op(0x15); // ISZERO
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_when_not_paused_packed_low_byte_eq(asm: &mut Asm, pause_slot: u8) {
    let ok = asm.new_label();
    emit_sload(asm, pause_slot);
    asm.push_u8(0xff);
    asm.op(0x16); // AND
    asm.push0();
    asm.op(0x14); // EQ zero
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_require_packed_low_byte_eq(asm: &mut Asm, pause_slot: u8, expected: u8) {
    let ok = asm.new_label();
    emit_sload(asm, pause_slot);
    asm.push_u8(0xff);
    asm.op(0x16); // AND
    asm.push_u64(u64::from(expected));
    asm.op(0x14); // EQ
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_packed_low_byte_bool_write(asm: &mut Asm, pause_slot: u8, set: bool) {
    let clear_mask = not_word(&word_from_u64(0xff));
    emit_sload(asm, pause_slot);
    asm.push_word(clear_mask);
    asm.op(0x16); // AND -> clear low byte, keep packed owner bits
    if set {
        asm.push_u8(1);
        asm.op(0x17); // OR -> set low byte bool
    }
    asm.push_u8(pause_slot);
    asm.op(0x55);
}

fn shifted_bool_field_mask() -> [u8; 32] {
    let mut mask = [0u8; 32];
    mask[11] = 0xff; // byte 20 from the least significant byte (bit 160..167)
    mask
}

fn shifted_bool_field_bit() -> [u8; 32] {
    let mut bit = [0u8; 32];
    bit[11] = 0x01;
    bit
}

fn emit_when_not_paused_shifted_low_byte(asm: &mut Asm, pause_slot: u8) {
    let ok = asm.new_label();
    emit_sload(asm, pause_slot);
    asm.push_u8(160);
    asm.op(0x1c); // SHR
    asm.push_u8(0xff);
    asm.op(0x16); // AND
    asm.op(0x15); // ISZERO
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_require_shifted_low_byte_eq(asm: &mut Asm, pause_slot: u8, expected: u8) {
    let ok = asm.new_label();
    emit_sload(asm, pause_slot);
    asm.push_u8(160);
    asm.op(0x1c); // SHR
    asm.push_u8(0xff);
    asm.op(0x16); // AND
    asm.push_u64(u64::from(expected));
    asm.op(0x14); // EQ
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_packed_shifted_bool_write(asm: &mut Asm, pause_slot: u8, set: bool) {
    let field_mask = shifted_bool_field_mask();
    let clear_mask = not_word(&field_mask);
    emit_sload(asm, pause_slot);
    asm.push_word(clear_mask);
    asm.op(0x16); // AND -> clear shifted bool byte
    if set {
        asm.push_word(shifted_bool_field_bit());
        asm.op(0x17); // OR -> set shifted bool bit
    }
    asm.push_u8(pause_slot);
    asm.op(0x55);
}

fn emit_require_ne(asm: &mut Asm, slot: u8, value: u8) {
    let ok = asm.new_label();
    emit_sload(asm, slot);
    asm.push_u64(u64::from(value));
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO -> != value
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

fn emit_only_owner(asm: &mut Asm, owner_slot: u8) {
    let ok = asm.new_label();
    asm.op(0x33); // CALLER
    emit_sload(asm, owner_slot);
    asm.op(0x14); // EQ
    asm.push_label(ok);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(ok);
    asm.op(0x5b);
}

// ---------------------------------------------------------------------------
// Shared fixture bodies
// ---------------------------------------------------------------------------

const PAUSE_SLOT: u8 = 1;
const BALANCE_BASE: u8 = 2;
const TOTAL_SUPPLY_SLOT: u8 = 0;

fn body_pause(guarded: bool) -> BodyFn {
    body_fn(move |asm| {
        if guarded {
            emit_when_not_paused(asm, PAUSE_SLOT);
        }
        emit_sstore(asm, PAUSE_SLOT, 1);
        end_stop(asm);
    })
}

fn body_unpause() -> BodyFn {
    body_fn(|asm| {
        emit_require_eq(asm, PAUSE_SLOT, 1);
        emit_sstore(asm, PAUSE_SLOT, 0);
        end_stop(asm);
    })
}

fn body_paused_view() -> BodyFn {
    body_fn(|asm| {
        emit_sload(asm, PAUSE_SLOT);
        end_stop(asm);
    })
}

fn body_deposit(guard: PauseGuardKind) -> BodyFn {
    body_fn(move |asm| {
        match guard {
            PauseGuardKind::WhenNotPaused => emit_when_not_paused(asm, PAUSE_SLOT),
            PauseGuardKind::WhenNotPausedEq => emit_when_not_paused_eq(asm, PAUSE_SLOT),
            PauseGuardKind::Inverted => emit_inverted_pause_guard(asm, PAUSE_SLOT),
            PauseGuardKind::None => {}
            PauseGuardKind::AfterMutation => {
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                emit_when_not_paused(asm, PAUSE_SLOT);
            }
            PauseGuardKind::AfterCall => {
                emit_empty_call(asm);
                emit_when_not_paused(asm, PAUSE_SLOT);
            }
        }
        if !matches!(
            guard,
            PauseGuardKind::AfterMutation | PauseGuardKind::AfterCall
        ) {
            emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
            emit_sstore(asm, TOTAL_SUPPLY_SLOT, 1);
        }
        end_stop(asm);
    })
}

fn body_withdraw() -> BodyFn {
    body_fn(|asm| {
        emit_when_not_paused(asm, PAUSE_SLOT);
        emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, true);
        emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0);
        end_stop(asm);
    })
}

fn body_transfer() -> BodyFn {
    body_fn(|asm| {
        emit_when_not_paused(asm, PAUSE_SLOT);
        emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, true);
        emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, false);
        emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0);
        emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, false, 1);
        end_stop(asm);
    })
}

fn body_balance_of() -> BodyFn {
    body_fn(|asm| {
        emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, false);
        end_stop(asm);
    })
}

fn body_total_supply() -> BodyFn {
    body_fn(|asm| {
        emit_sload(asm, TOTAL_SUPPLY_SLOT);
        end_stop(asm);
    })
}

#[derive(Clone, Copy)]
enum PauseGuardKind {
    WhenNotPaused,
    WhenNotPausedEq,
    Inverted,
    None,
    AfterMutation,
    AfterCall,
}

fn clean_pausable_entries() -> Vec<(&'static str, BodyFn)> {
    vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("paused()", body_paused_view()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        ("transfer(address,uint256)", body_transfer()),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak_selectors_are_verified_from_scratch() {
    let expected = [
        ("pause()", "0x8456cb59"),
        ("unpause()", "0x3f4ba83a"),
        ("paused()", "0x5c975abb"),
        ("deposit()", "0xd0e30db0"),
        ("withdraw(uint256)", "0x2e1a7d4d"),
        ("transfer(address,uint256)", "0xa9059cbb"),
        ("emergencyWithdraw()", "0xdb2e21bc"),
        ("balanceOf(address)", "0x70a08231"),
        ("totalSupply()", "0x18160ddd"),
        ("approve(address,uint256)", "0x095ea7b3"),
        ("mint(address,uint256)", "0x40c10f19"),
        ("setFee(uint256)", "0x69fe0e2d"),
        ("clearSlot()", "0x33caf303"),
        ("writeSlot()", "0xc782f2e4"),
        ("writeCalldata()", "0xe46be9ce"),
        ("pureMath()", "0x53388c20"),
        ("staticView()", "0x6a98621f"),
        ("writeDead()", "0xd982ce81"),
        ("writeTransient()", "0x3ae6e931"),
        ("readTransient()", "0xee412300"),
        ("writeSlot7()", "0x125d7fb6"),
        ("readSlot7()", "0x6267671e"),
        ("solidityMapping()", "0x5fe1e76b"),
        ("vyperMapping()", "0x81d1dd2b"),
        ("stateA()", "0x35e4b91f"),
        ("stateB()", "0x1e9db769"),
        ("stateC()", "0x45fa9fe5"),
        ("stateDead()", "0x45905883"),
        ("guardCall()", "0x17e9a736"),
        ("invertedMutator()", "0x2f83b80f"),
        ("postStoreMutator()", "0x108348a7"),
        ("postCallMutator()", "0xa1d745dd"),
        ("loopForever()", "0xa8dba670"),
        ("adminMutator()", "0x67b42589"),
        ("readMapped()", "0xae3ee8af"),
        ("writeMapped()", "0x4148bcce"),
        ("onlyCall()", "0xfea754a6"),
        ("staticCallOnly()", "0xc27c22dd"),
        ("setState(uint8)", "0x56de96db"),
        ("advance()", "0xea105ac7"),
        ("reset()", "0xd826f88f"),
    ];
    for (signature, hex_selector) in expected {
        assert_eq!(
            selector_string(signature),
            hex_selector,
            "selector mismatch for {signature}"
        );
    }
    assert_eq!(selector_string("pause()"), SEL_PAUSE);
    assert_eq!(selector_string("unpause()"), SEL_UNPAUSE);
    assert_eq!(selector_string("paused()"), SEL_PAUSED);
    assert_eq!(
        selector_string("emergencyWithdraw()"),
        SEL_EMERGENCY_WITHDRAW
    );
}

#[test]
fn recovers_dispatcher_and_per_function_storage_matrix() {
    let code = build_contract(clean_pausable_entries());
    let report = analyze_contract(&code);

    let selectors: Vec<&str> = report
        .functions
        .iter()
        .map(|row| row.selector.as_str())
        .collect();
    assert_eq!(selectors.len(), 8);
    assert!(selectors.contains(&SEL_PAUSE));
    assert!(selectors.contains(&SEL_UNPAUSE));
    assert!(selectors.contains(&SEL_PAUSED));

    let paused = report.function_row(SEL_PAUSED).unwrap();
    assert_eq!(paused.mutability, EffectiveMutability::View);
    assert_eq!(paused.reads, vec!["0x1".to_string()]);

    let deposit = report.function_row("0xd0e30db0").unwrap();
    assert_eq!(deposit.mutability, EffectiveMutability::Mutating);
    assert!(deposit.writes.contains(&"mapping:solidity:0x2".to_string()));
    assert!(deposit.writes.contains(&"0x0".to_string()));
    assert!(deposit.deletes.is_empty());

    let withdraw = report.function_row("0x2e1a7d4d").unwrap();
    assert!(withdraw.reads.contains(&"mapping:solidity:0x2".to_string()));
    assert!(
        withdraw
            .deletes
            .contains(&"mapping:solidity:0x2".to_string())
    );
    assert!(withdraw.writes.is_empty());

    let pause = report.function_row(SEL_PAUSE).unwrap();
    assert!(pause.writes.contains(&"0x1".to_string()));
    let unpause = report.function_row(SEL_UNPAUSE).unwrap();
    assert!(unpause.deletes.contains(&"0x1".to_string()));
}

#[test]
fn clean_pausable_vault_has_zero_findings() {
    let code = build_contract(clean_pausable_entries());
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    let pause_row = report.function_row(SEL_PAUSE).unwrap();
    assert_eq!(pause_row.mutability, EffectiveMutability::Mutating);
}

#[test]
fn missing_when_not_paused_flags_exact_unguarded_selector() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("paused()", body_paused_view()),
        ("deposit()", body_deposit(PauseGuardKind::None)),
        ("withdraw(uint256)", body_withdraw()),
        ("transfer(address,uint256)", body_transfer()),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ];
    let report = analyze_contract(&build_contract(entries));
    let gaps = report.findings_of(FindingKind::PauseGuardCoverageGap);
    assert_eq!(gaps.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(gaps[0].severity, Severity::High);
    assert_eq!(gaps[0].selector.as_deref(), Some("0xd0e30db0"));
    assert_eq!(gaps[0].slot.as_deref(), Some("0x1"));
}

#[test]
fn eq_zero_pause_guard_is_accepted() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPausedEq)),
        ("withdraw(uint256)", body_withdraw()),
        ("transfer(address,uint256)", body_transfer()),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ];
    let report = analyze_contract(&build_contract(entries));
    assert!(
        report
            .findings_of(FindingKind::PauseGuardCoverageGap)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn pause_and_unpause_are_not_flagged_as_gaps() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        ("balanceOf(address)", body_balance_of()),
    ];
    let report = analyze_contract(&build_contract(entries));
    let gaps = report.findings_of(FindingKind::PauseGuardCoverageGap);
    assert!(gaps.is_empty(), "findings: {:?}", report.findings);
}

#[test]
fn emergency_withdraw_is_exempt_from_pause_gap() {
    let mut entries = clean_pausable_entries();
    entries.push((
        "emergencyWithdraw()",
        body_fn(|asm| {
            emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0);
            emit_empty_call(asm);
            end_stop(asm);
        }),
    ));
    let report = analyze_contract(&build_contract(entries));
    let gaps = report.findings_of(FindingKind::PauseGuardCoverageGap);
    assert!(
        gaps.iter()
            .all(|finding| finding.selector.as_deref() != Some(SEL_EMERGENCY_WITHDRAW)),
        "emergencyWithdraw should be exempt: {:?}",
        report.findings
    );
    assert!(gaps.is_empty(), "findings: {:?}", report.findings);
}

#[test]
fn view_and_pure_functions_never_flagged_for_pause_gap() {
    let mut entries = clean_pausable_entries();
    entries.push((
        "pureMath()",
        body_fn(|asm| {
            asm.push_u8(0x03);
            asm.push_u8(0x04);
            asm.op(0x01); // ADD
            asm.op(0x50); // POP
            end_stop(asm);
        }),
    ));
    entries.push((
        "staticView()",
        body_fn(|asm| {
            emit_empty_staticcall(asm);
            end_stop(asm);
        }),
    ));
    let report = analyze_contract(&build_contract(entries));
    assert_eq!(
        report.function_row("0x53388c20").unwrap().mutability,
        EffectiveMutability::Pure
    );
    assert_eq!(
        report.function_row("0x6a98621f").unwrap().mutability,
        EffectiveMutability::View
    );
    assert!(
        report
            .findings_of(FindingKind::PauseGuardCoverageGap)
            .is_empty()
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn inverted_pause_polarity_is_rejected() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::Inverted)),
        ("withdraw(uint256)", body_withdraw()),
        ("transfer(address,uint256)", body_transfer()),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ];
    let report = analyze_contract(&build_contract(entries));
    let gaps = report.findings_of(FindingKind::PauseGuardCoverageGap);
    assert_eq!(gaps.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(gaps[0].selector.as_deref(), Some("0xd0e30db0"));
}

#[test]
fn all_inverted_guards_do_not_establish_pause_mechanism() {
    let inverted_mutator = || -> BodyFn {
        body_fn(|asm| {
            emit_inverted_pause_guard(asm, PAUSE_SLOT);
            emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
            end_stop(asm);
        })
    };
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", inverted_mutator()),
        ("withdraw(uint256)", inverted_mutator()),
        ("transfer(address,uint256)", inverted_mutator()),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ];
    let report = analyze_contract(&build_contract(entries));
    // No mutator has a valid dominating pause guard, so the pause mechanism itself is not
    // established and inverted checks must not be accepted as coverage.
    assert!(
        report
            .findings_of(FindingKind::PauseGuardCoverageGap)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn post_sstore_pause_check_is_not_dominating() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::AfterMutation)),
        ("withdraw(uint256)", body_withdraw()),
        ("transfer(address,uint256)", body_transfer()),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ];
    let report = analyze_contract(&build_contract(entries));
    let gaps = report.findings_of(FindingKind::PauseGuardCoverageGap);
    assert_eq!(gaps.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(gaps[0].selector.as_deref(), Some("0xd0e30db0"));
}

#[test]
fn post_call_pause_check_is_not_dominating() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::AfterCall)),
        ("withdraw(uint256)", body_withdraw()),
        ("transfer(address,uint256)", body_transfer()),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ];
    let report = analyze_contract(&build_contract(entries));
    let gaps = report.findings_of(FindingKind::PauseGuardCoverageGap);
    assert_eq!(gaps.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(gaps[0].selector.as_deref(), Some("0xd0e30db0"));
}

#[test]
fn call_only_mutator_without_guard_is_flagged() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        (
            "transfer(address,uint256)",
            body_fn(|asm| {
                emit_empty_call(asm);
                end_stop(asm);
            }),
        ),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ];
    let report = analyze_contract(&build_contract(entries));
    let gaps = report.findings_of(FindingKind::PauseGuardCoverageGap);
    assert_eq!(gaps.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(gaps[0].selector.as_deref(), Some("0xa9059cbb"));
}

#[test]
fn staticcall_only_function_is_view_and_not_flagged() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        (
            "staticCallOnly()",
            body_fn(|asm| {
                emit_empty_staticcall(asm);
                end_stop(asm);
            }),
        ),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
    ];
    let report = analyze_contract(&build_contract(entries));
    assert_eq!(
        report.function_row("0xc27c22dd").unwrap().mutability,
        EffectiveMutability::View
    );
    assert!(
        report
            .findings_of(FindingKind::PauseGuardCoverageGap)
            .is_empty()
    );
}

#[test]
fn solidity_and_vyper_mapping_bases_are_recovered() {
    let entries = vec![
        (
            "solidityMapping()",
            body_fn(|asm| {
                emit_mapping_read(asm, 3, MappingOrder::Solidity, true);
                end_stop(asm);
            }),
        ),
        (
            "vyperMapping()",
            body_fn(|asm| {
                emit_mapping_read(asm, 4, MappingOrder::Vyper, false);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let sol = report.function_row("0x5fe1e76b").unwrap();
    assert_eq!(sol.mutability, EffectiveMutability::View);
    assert!(sol.reads.contains(&"mapping:solidity:0x3".to_string()));
    let vy = report.function_row("0x81d1dd2b").unwrap();
    assert!(vy.reads.contains(&"mapping:vyper:0x4".to_string()));

    // Mapping writes in a second step also retain the mapping base and order.
    let writer = build_contract(vec![(
        "writeMapped()",
        body_fn(|asm| {
            emit_mapping_write_const(asm, 4, MappingOrder::Vyper, true, 1);
            end_stop(asm);
        }),
    )]);
    let writer_report = analyze_contract(&writer);
    let row = writer_report.function_row("0x4148bcce").unwrap();
    assert!(row.writes.contains(&"mapping:vyper:0x4".to_string()));
}

#[test]
fn delete_vs_write_classification() {
    let entries = vec![
        (
            "clearSlot()",
            body_fn(|asm| {
                emit_sstore(asm, 0, 0);
                end_stop(asm);
            }),
        ),
        (
            "writeSlot()",
            body_fn(|asm| {
                emit_sstore(asm, 0, 1);
                end_stop(asm);
            }),
        ),
        (
            "writeCalldata()",
            body_fn(|asm| {
                emit_sstore_calldata(asm, 1, 4);
                end_stop(asm);
            }),
        ),
        ("readSlot7()", {
            body_fn(|asm| {
                emit_sload(asm, 0);
                end_stop(asm);
            })
        }),
    ];
    let report = analyze_contract(&build_contract(entries));
    let clear = report.function_row("0x33caf303").unwrap();
    assert_eq!(clear.deletes, vec!["0x0".to_string()]);
    assert!(clear.writes.is_empty());

    let write = report.function_row("0xc782f2e4").unwrap();
    assert_eq!(write.writes, vec!["0x0".to_string()]);
    assert!(write.deletes.is_empty());

    let dynamic = report.function_row("0xe46be9ce").unwrap();
    assert_eq!(dynamic.writes, vec!["0x1".to_string()]);
    assert!(dynamic.deletes.is_empty());
}

#[test]
fn eip1967_and_custom_full_width_slots_are_preserved() {
    let eip1967: [u8; 32] =
        hex::decode("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
            .unwrap()
            .try_into()
            .unwrap();
    let erc7201: [u8; 32] =
        hex::decode("f0c2246c7b4a4f0e6f88f6e5f2b7a3d19c5e8b1a2d4f60718293a4b5c6d7e8f9")
            .unwrap()
            .try_into()
            .unwrap();
    let entries = vec![
        (
            "writeSlot()",
            body_fn(move |asm| {
                emit_sstore_word(asm, eip1967, 1);
                end_stop(asm);
            }),
        ),
        (
            "readSlot7()",
            body_fn(move |asm| {
                emit_sload_word(asm, erc7201);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let writer = report.function_row("0xc782f2e4").unwrap();
    assert!(writer.writes.contains(&format_word(&eip1967)));
    let reader = report.function_row("0x6267671e").unwrap();
    assert!(reader.reads.contains(&format_word(&erc7201)));
}

#[test]
fn effective_mutability_uses_only_reachable_operations() {
    let entries = vec![
        (
            "pureMath()",
            body_fn(|asm| {
                asm.push_u8(2);
                asm.push_u8(3);
                asm.op(0x01);
                asm.op(0x50);
                end_stop(asm);
            }),
        ),
        (
            "paused()",
            body_fn(|asm| {
                emit_sload(asm, 5);
                end_stop(asm);
            }),
        ),
        (
            "writeSlot()",
            body_fn(|asm| {
                emit_sstore(asm, 5, 2);
                // Unreachable block after STOP must not influence reachable analysis.
                end_stop(asm);
                asm.op(0x5b);
                emit_sstore(asm, 99, 1);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    assert_eq!(
        report.function_row("0x53388c20").unwrap().mutability,
        EffectiveMutability::Pure
    );
    assert_eq!(
        report.function_row(SEL_PAUSED).unwrap().mutability,
        EffectiveMutability::View
    );
    let writer = report.function_row("0xc782f2e4").unwrap();
    assert_eq!(writer.mutability, EffectiveMutability::Mutating);
    assert!(!writer.writes.contains(&"0x63".to_string()));
}

#[test]
fn erc20_interference_graph_has_writewrite_and_readwrite_edges() {
    let entries = vec![
        (
            "deposit()",
            body_fn(|asm| {
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                emit_sstore(asm, TOTAL_SUPPLY_SLOT, 1);
                end_stop(asm);
            }),
        ),
        ("balanceOf(address)", body_balance_of()),
        ("totalSupply()", body_total_supply()),
        (
            "transfer(address,uint256)",
            body_fn(|asm| {
                emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, true);
                emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, false);
                emit_mapping_write_calldata(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0x24);
                end_stop(asm);
            }),
        ),
        (
            "withdraw(uint256)",
            body_fn(|asm| {
                emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, true);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let deposit = "0xd0e30db0";
    let balance = "0x70a08231";
    let transfer = "0xa9059cbb";
    let withdraw = "0x2e1a7d4d";
    let pair_ww = report
        .conflicts
        .iter()
        .find(|pair| {
            (pair.a == deposit && pair.b == withdraw) || (pair.a == withdraw && pair.b == deposit)
        })
        .expect("deposit/withdraw share balance mapping write");
    assert!(pair_ww.write_write);
    assert!(pair_ww.shared_writes.contains(&"mapping:0x2".to_string()));

    let pair_rw = report
        .conflicts
        .iter()
        .find(|pair| {
            (pair.a == balance && pair.b == transfer) || (pair.a == transfer && pair.b == balance)
        })
        .expect("balanceOf reads what transfer writes");
    assert!(pair_rw.read_write);

    let index = |selector: &str| {
        report
            .matrix
            .functions
            .iter()
            .position(|candidate| candidate == selector)
            .unwrap()
    };
    let transfer_idx = index(transfer);
    let balance_idx = index(balance);
    assert!(report.matrix.cells[transfer_idx][balance_idx].read_write);
    assert!(!report.matrix.cells[transfer_idx][balance_idx].write_write);
}

#[test]
fn deterministic_json_and_interference_matrix_are_stable() {
    let code = build_contract(clean_pausable_entries());
    let first = analyze_contract(&code);
    let second = analyze_contract(&code);
    assert_eq!(first.to_json(), second.to_json());
    assert_eq!(first.to_dot(), second.to_dot());
    assert_eq!(first.matrix.functions, second.matrix.functions);

    let value: serde_json::Value = serde_json::from_str(&first.to_json()).unwrap();
    assert!(value["functions"].is_array());
    assert!(value["matrix"]["functions"].is_array());
    assert!(value["matrix"]["cells"].is_array());
    let rows = value["matrix"]["cells"].as_array().unwrap();
    assert_eq!(rows.len(), first.functions.len());
    assert_eq!(rows[0].as_array().unwrap().len(), first.functions.len());
    assert_eq!(first.matrix.functions.len(), first.matrix.cells.len());
}

#[test]
fn dot_export_escapes_special_characters() {
    assert_eq!(
        escape_dot_label("a\"b\\c\nd\te\r"),
        "a\\\"b\\\\c\\nd\\te\\r"
    );
    let weird = FunctionMatrixRow {
        selector: "0x1\"2\\3\n4".to_string(),
        entry_pc: 0,
        mutability: EffectiveMutability::View,
        reads: Vec::new(),
        writes: Vec::new(),
        deletes: Vec::new(),
        bounded: false,
    };
    let conflict = ConflictPair {
        a: weird.selector.clone(),
        b: "0xabcd".to_string(),
        write_write: true,
        read_write: true,
        shared_writes: Vec::new(),
        read_write_slots: Vec::new(),
    };
    let dot = render_dot(&[weird], &[conflict]);
    assert!(dot.starts_with("digraph storage_interference {"));
    assert!(dot.contains("\"0x1\\\"2\\\\3\\n4\""));
    assert!(dot.contains("label=\"WriteWrite/ReadWrite\""));
    assert!(dot.ends_with("}\n"));
}

#[test]
fn clean_three_state_lifecycle_fsm_reconstructed() {
    let state_slot = 0u8;
    let entries = vec![
        (
            "stateA()",
            body_fn(move |asm| {
                emit_require_eq(asm, state_slot, 0);
                emit_sstore(asm, state_slot, 1);
                end_stop(asm);
            }),
        ),
        (
            "stateB()",
            body_fn(move |asm| {
                emit_require_eq(asm, state_slot, 1);
                emit_sstore(asm, state_slot, 2);
                end_stop(asm);
            }),
        ),
        (
            "stateC()",
            body_fn(move |asm| {
                emit_require_eq(asm, state_slot, 2);
                emit_sstore(asm, state_slot, 0);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    assert!(
        report
            .findings_of(FindingKind::IrreversibleOrUnreachableFsmState)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
    let fsm = report
        .fsm
        .iter()
        .find(|summary| summary.slot == "0x0")
        .expect("state slot FSM");
    assert_eq!(fsm.declared_states, vec![0, 1, 2]);
    let transitions: Vec<(u8, u8, &str)> = fsm
        .transitions
        .iter()
        .map(|t| (t.from, t.to, t.selector.as_str()))
        .collect();
    assert_eq!(
        transitions,
        vec![
            (0, 1, "0x35e4b91f"),
            (1, 2, "0x1e9db769"),
            (2, 0, "0x45fa9fe5")
        ]
    );
}

#[test]
fn unreachable_declared_fsm_state_is_flagged() {
    let state_slot = 0u8;
    let entries = vec![
        (
            "stateA()",
            body_fn(move |asm| {
                emit_require_eq(asm, state_slot, 0);
                emit_sstore(asm, state_slot, 1);
                end_stop(asm);
            }),
        ),
        (
            "stateB()",
            body_fn(move |asm| {
                emit_require_eq(asm, state_slot, 1);
                emit_sstore(asm, state_slot, 2);
                end_stop(asm);
            }),
        ),
        (
            "stateC()",
            body_fn(move |asm| {
                emit_require_eq(asm, state_slot, 2);
                emit_sstore(asm, state_slot, 0);
                end_stop(asm);
            }),
        ),
        (
            "stateDead()",
            body_fn(move |asm| {
                emit_require_eq(asm, state_slot, 3);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let findings = report.findings_of(FindingKind::IrreversibleOrUnreachableFsmState);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].slot.as_deref(), Some("0x0"));
    assert_eq!(findings[0].state, Some(3));
}

#[test]
fn irreversible_pause_without_unpause_is_flagged() {
    let entries = vec![
        ("pause()", body_pause(true)),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        ("balanceOf(address)", body_balance_of()),
    ];
    let report = analyze_contract(&build_contract(entries));
    let findings = report.findings_of(FindingKind::IrreversibleOrUnreachableFsmState);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].slot.as_deref(), Some("0x1"));
    assert_eq!(findings[0].selector.as_deref(), Some(SEL_PAUSE));
    assert!(findings[0].detail.contains("one-way pause"));
}

#[test]
fn clean_pause_unpause_fsm_roundtrip_has_no_irreversible_finding() {
    let code = build_contract(clean_pausable_entries());
    let report = analyze_contract(&code);
    let pause_fsm = report
        .fsm
        .iter()
        .find(|summary| summary.slot == "0x1")
        .expect("pause slot FSM summary");
    let has_pause_edge = pause_fsm
        .transitions
        .iter()
        .any(|t| t.from == 0 && t.to == 1 && t.selector == SEL_PAUSE);
    let has_unpause_edge = pause_fsm
        .transitions
        .iter()
        .any(|t| t.from == 1 && t.to == 0 && t.selector == SEL_UNPAUSE);
    assert!(has_pause_edge, "transitions: {:?}", pause_fsm.transitions);
    assert!(has_unpause_edge, "transitions: {:?}", pause_fsm.transitions);
    assert!(
        report
            .findings_of(FindingKind::IrreversibleOrUnreachableFsmState)
            .is_empty()
    );
}

#[test]
fn write_only_dead_storage_slot_is_flagged() {
    let entries = vec![
        (
            "writeDead()",
            body_fn(|asm| {
                emit_sstore(asm, 7, 1);
                end_stop(asm);
            }),
        ),
        (
            "writeSlot()",
            body_fn(|asm| {
                emit_sstore(asm, 0, 1);
                end_stop(asm);
            }),
        ),
        (
            "readSlot7()",
            body_fn(|asm| {
                emit_sload(asm, 0);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let findings = report.findings_of(FindingKind::WriteOnlyDeadStorageSlot);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].severity, Severity::Low);
    assert_eq!(findings[0].slot.as_deref(), Some("0x7"));
    assert!(findings[0].slot.as_deref() != Some("0x0"));
}

#[test]
fn read_only_storage_slot_is_not_flagged_dead() {
    let entries = vec![(
        "readSlot7()",
        body_fn(|asm| {
            emit_sload(asm, 9);
            end_stop(asm);
        }),
    )];
    let report = analyze_contract(&build_contract(entries));
    assert!(
        report
            .findings_of(FindingKind::WriteOnlyDeadStorageSlot)
            .is_empty()
    );
}

#[test]
fn transient_tstore_tload_are_ignored_for_dead_storage() {
    let entries = vec![
        (
            "writeTransient()",
            body_fn(|asm| {
                emit_tstore(asm, 9, 1);
                end_stop(asm);
            }),
        ),
        (
            "readTransient()",
            body_fn(|asm| {
                emit_tload_pop(asm, 10);
                end_stop(asm);
            }),
        ),
        (
            "writeSlot7()",
            body_fn(|asm| {
                emit_sstore(asm, 7, 1);
                end_stop(asm);
            }),
        ),
        (
            "readSlot7()",
            body_fn(|asm| {
                emit_tload_pop(asm, 7);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let findings = report.findings_of(FindingKind::WriteOnlyDeadStorageSlot);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].slot.as_deref(), Some("0x7"));
    assert!(report.function_row("0x3ae6e931").unwrap().writes.is_empty());
    assert!(report.function_row("0xee412300").unwrap().reads.is_empty());
}

fn metadata_tail_cbor() -> Vec<u8> {
    // CBOR map {"ipfs": h'54555b00', "solc": h'00081a'} + 2-byte big-endian length.
    let mut cbor = vec![
        0xa2, 0x64, b'i', b'p', b'f', b's', 0x44, 0x54, 0x55, 0x5b, 0x00, 0x64, b's', b'o', b'l',
        b'c', 0x43, 0x00, 0x08, 0x1a,
    ];
    let len = cbor.len() as u16;
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

#[test]
fn cbor_metadata_tail_does_not_spoof_storage_analysis() {
    let mut code = build_contract(clean_pausable_entries());
    let base_report = analyze_contract(&code);
    let tail = metadata_tail_cbor();
    code.extend_from_slice(&tail);
    let (analysis, _, _) = analyze_bytecode(&code);
    assert!(analysis.metadata.is_some());
    let with_tail = analyze_contract(&code);
    assert_eq!(base_report.to_json(), with_tail.to_json());
    assert!(
        with_tail
            .findings_of(FindingKind::WriteOnlyDeadStorageSlot)
            .is_empty()
    );
    assert_eq!(base_report.functions.len(), with_tail.functions.len());
}

#[test]
fn malformed_cbor_and_unreachable_data_are_ignored() {
    let mut code = build_contract(clean_pausable_entries());
    // Unreachable bytes after the final function contain SLOAD/SSTORE-like opcodes and
    // a bogus CBOR length; they must never contribute storage events.
    code.extend_from_slice(&[0x62, 0x05, 0x54, 0x55, 0x00, 0x33, 0x55, 0x00, 0xff, 0xff]);
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    for row in &report.functions {
        assert!(!row.reads.contains(&"0x5".to_string()));
        assert!(!row.writes.contains(&"0x5".to_string()));
    }
}

#[test]
fn malformed_bytecode_never_panics() {
    let samples: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x00],
        vec![0x7f, 0x01],
        vec![0x5b, 0x56],
        vec![0xff, 0xff, 0xff, 0xff],
        (0u8..=255).collect(),
    ];
    for sample in samples {
        let report = analyze_contract(&sample);
        let json = report.to_json();
        assert!(json.starts_with('{'));
        let dot = report.to_dot();
        assert!(dot.starts_with("digraph storage_interference"));
    }
}

#[test]
fn adversarial_24kib_contract_completes_under_one_second() {
    let mut asm = Asm::new();
    let revert = asm.new_label();
    let body = asm.new_label();
    asm.op(0x36);
    asm.push_u8(0x04);
    asm.op(0x10);
    asm.push_label(revert);
    asm.op(0x57);
    asm.push0();
    asm.op(0x35);
    asm.push_u8(0xe0);
    asm.op(0x1c);
    asm.op(0x80);
    asm.push_u32(u32::from_be_bytes(selector_of("loopForever()")));
    asm.op(0x14);
    asm.push_label(body);
    asm.op(0x57);
    asm.jump(revert);
    asm.bind(revert);
    asm.op(0x5b);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.bind(body);
    asm.op(0x5b);
    let loop_label = asm.new_label();
    asm.bind(loop_label);
    asm.op(0x5b);
    emit_when_not_paused(&mut asm, PAUSE_SLOT);
    emit_sstore(&mut asm, 3, 1);
    asm.jump(loop_label);
    // Pad with unreachable PUSH32 data to reach >= 24 KiB raw bytecode.
    asm.op(0x00);
    while asm.bytes.len() < 24 * 1024 {
        asm.op(0x7f);
        asm.emit(&[
            0xde, 0xad, 0xbe, 0xef, 0x00, 0x55, 0x54, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
            0x16, 0x17, 0x18, 0x19,
        ]);
    }
    let code = asm.finish();
    assert!(code.len() >= 24 * 1024);
    let started = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_millis() < 1000,
        "extraction exceeded 1s bound: {:?}",
        elapsed
    );
    assert!(report.to_json().starts_with('{'));
    // The malformed loop must be bounded and terminate cleanly.
    assert!(
        report
            .findings
            .iter()
            .all(|finding| { !matches!(finding.kind, FindingKind::PauseGuardCoverageGap) })
    );
}

#[test]
fn packed_low_byte_and_mask_pause_guard_is_precise() {
    let entries = vec![
        (
            "pause()",
            body_fn(|asm| {
                emit_when_not_paused_packed_low_byte(asm, 0);
                emit_packed_low_byte_bool_write(asm, 0, true);
                end_stop(asm);
            }),
        ),
        (
            "unpause()",
            body_fn(|asm| {
                emit_require_packed_low_byte_eq(asm, 0, 1);
                emit_packed_low_byte_bool_write(asm, 0, false);
                end_stop(asm);
            }),
        ),
        (
            "paused()",
            body_fn(|asm| {
                emit_sload(asm, 0);
                asm.push_u8(0xff);
                asm.op(0x16);
                asm.op(0x50);
                end_stop(asm);
            }),
        ),
        (
            "deposit()",
            body_fn(|asm| {
                emit_when_not_paused_packed_low_byte(asm, 0);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                end_stop(asm);
            }),
        ),
        (
            "withdraw(uint256)",
            body_fn(|asm| {
                emit_when_not_paused_packed_low_byte_eq(asm, 0);
                emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, true);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0);
                end_stop(asm);
            }),
        ),
        ("balanceOf(address)", body_balance_of()),
    ];
    let report = analyze_contract(&build_contract(entries));
    assert!(
        report.findings.is_empty(),
        "packed pausable false positive: {:?}",
        report.findings
    );
    assert_eq!(
        report.function_row(SEL_PAUSE).unwrap().writes,
        vec!["0x0".to_string()]
    );
    assert!(report.function_row(SEL_UNPAUSE).unwrap().deletes.is_empty());
    assert_eq!(
        report.function_row(SEL_UNPAUSE).unwrap().writes,
        vec!["0x0".to_string()]
    );
}

#[test]
fn packed_shifted_and_shift_mask_pause_guard_is_precise() {
    let entries = vec![
        (
            "pause()",
            body_fn(|asm| {
                emit_when_not_paused_shifted_low_byte(asm, 0);
                emit_packed_shifted_bool_write(asm, 0, true);
                end_stop(asm);
            }),
        ),
        (
            "unpause()",
            body_fn(|asm| {
                emit_require_shifted_low_byte_eq(asm, 0, 1);
                emit_packed_shifted_bool_write(asm, 0, false);
                end_stop(asm);
            }),
        ),
        (
            "paused()",
            body_fn(|asm| {
                emit_sload(asm, 0);
                asm.push_u8(160);
                asm.op(0x1c);
                asm.push_u8(0xff);
                asm.op(0x16);
                asm.op(0x50);
                end_stop(asm);
            }),
        ),
        (
            "deposit()",
            body_fn(|asm| {
                emit_when_not_paused_shifted_low_byte(asm, 0);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                end_stop(asm);
            }),
        ),
        (
            "withdraw(uint256)",
            body_fn(|asm| {
                emit_require_shifted_low_byte_eq(asm, 0, 0);
                emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, true);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0);
                end_stop(asm);
            }),
        ),
        ("balanceOf(address)", body_balance_of()),
    ];
    let report = analyze_contract(&build_contract(entries));
    assert!(
        report.findings.is_empty(),
        "shifted packed pausable false positive: {:?}",
        report.findings
    );
    assert_eq!(
        report.function_row(SEL_PAUSE).unwrap().writes,
        vec!["0x0".to_string()]
    );
    assert_eq!(
        report.function_row(SEL_UNPAUSE).unwrap().writes,
        vec!["0x0".to_string()]
    );
}

#[test]
fn reentrancy_locks_do_not_look_like_pausable_slots() {
    let lock_zero_one = vec![
        (
            "deposit()",
            body_fn(|asm| {
                emit_require_eq(asm, 9, 0);
                emit_sstore(asm, 9, 1);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                emit_sstore(asm, 9, 0);
                end_stop(asm);
            }),
        ),
        (
            "withdraw(uint256)",
            body_fn(|asm| {
                emit_require_eq(asm, 9, 0);
                emit_sstore(asm, 9, 1);
                emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, true);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0);
                emit_sstore(asm, 9, 0);
                end_stop(asm);
            }),
        ),
        (
            "setFee(uint256)",
            body_fn(|asm| {
                emit_sstore_calldata(asm, 3, 4);
                end_stop(asm);
            }),
        ),
        (
            "fee()",
            body_fn(|asm| {
                emit_sload(asm, 3);
                end_stop(asm);
            }),
        ),
        ("balanceOf(address)", body_balance_of()),
    ];
    let report_zero_one = analyze_contract(&build_contract(lock_zero_one));
    assert!(
        report_zero_one.findings.is_empty(),
        "0/1 reentrancy lock false positive: {:?}",
        report_zero_one.findings
    );

    let lock_two_one = vec![
        (
            "deposit()",
            body_fn(|asm| {
                emit_require_ne(asm, 9, 2);
                emit_sstore(asm, 9, 2);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                emit_sstore(asm, 9, 1);
                end_stop(asm);
            }),
        ),
        (
            "withdraw(uint256)",
            body_fn(|asm| {
                emit_require_ne(asm, 9, 2);
                emit_sstore(asm, 9, 2);
                emit_mapping_read(asm, BALANCE_BASE, MappingOrder::Solidity, true);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 0);
                emit_sstore(asm, 9, 1);
                end_stop(asm);
            }),
        ),
        ("balanceOf(address)", body_balance_of()),
    ];
    let report_two_one = analyze_contract(&build_contract(lock_two_one));
    assert!(
        report_two_one.findings.is_empty(),
        "2/1 reentrancy lock false positive: {:?}",
        report_two_one.findings
    );
}

#[test]
fn push0_sstore_is_delete_not_write() {
    let entries = vec![
        (
            "clearSlot()",
            body_fn(|asm| {
                asm.push0();
                asm.push_u8(0);
                asm.op(0x55);
                end_stop(asm);
            }),
        ),
        (
            "writeSlot()",
            body_fn(|asm| {
                asm.push_u8(1);
                asm.push_u8(0);
                asm.op(0x55);
                end_stop(asm);
            }),
        ),
        (
            "readSlot7()",
            body_fn(|asm| {
                emit_sload(asm, 0);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let clear = report.function_row("0x33caf303").unwrap();
    assert_eq!(clear.deletes, vec!["0x0".to_string()]);
    assert!(clear.writes.is_empty());
    let write = report.function_row("0xc782f2e4").unwrap();
    assert_eq!(write.writes, vec!["0x0".to_string()]);
    assert!(write.deletes.is_empty());
    assert!(
        report
            .findings_of(FindingKind::WriteOnlyDeadStorageSlot)
            .is_empty()
    );
}

#[test]
fn three_hop_fsm_reachability_and_disconnected_state_precision() {
    let valid_entries = vec![
        (
            "stateA()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 0);
                emit_sstore(asm, 0, 1);
                end_stop(asm);
            }),
        ),
        (
            "stateB()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 1);
                emit_sstore(asm, 0, 2);
                end_stop(asm);
            }),
        ),
        (
            "stateC()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 2);
                emit_sstore(asm, 0, 3);
                end_stop(asm);
            }),
        ),
        (
            "reset()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 3);
                emit_sstore(asm, 0, 0);
                end_stop(asm);
            }),
        ),
    ];
    let valid = analyze_contract(&build_contract(valid_entries));
    assert!(
        valid.findings.is_empty(),
        "3-hop reachable FSM false positive: {:?}",
        valid.findings
    );
    let fsm = valid
        .fsm
        .iter()
        .find(|summary| summary.slot == "0x0")
        .expect("state slot FSM");
    assert_eq!(fsm.declared_states, vec![0, 1, 2, 3]);
    let edges: Vec<(u8, u8)> = fsm
        .transitions
        .iter()
        .map(|transition| (transition.from, transition.to))
        .collect();
    for edge in [(0, 1), (1, 2), (2, 3), (3, 0)] {
        assert!(edges.contains(&edge), "missing edge {edge:?}: {edges:?}");
    }

    let with_dead = vec![
        (
            "stateA()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 0);
                emit_sstore(asm, 0, 1);
                end_stop(asm);
            }),
        ),
        (
            "stateB()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 1);
                emit_sstore(asm, 0, 2);
                end_stop(asm);
            }),
        ),
        (
            "stateC()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 2);
                emit_sstore(asm, 0, 3);
                end_stop(asm);
            }),
        ),
        (
            "reset()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 3);
                emit_sstore(asm, 0, 0);
                end_stop(asm);
            }),
        ),
        (
            "stateDead()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 4);
                end_stop(asm);
            }),
        ),
    ];
    let disconnected = analyze_contract(&build_contract(with_dead));
    let findings = disconnected.findings_of(FindingKind::IrreversibleOrUnreachableFsmState);
    assert_eq!(findings.len(), 1, "findings: {:?}", disconnected.findings);
    assert_eq!(findings[0].slot.as_deref(), Some("0x0"));
    assert_eq!(findings[0].state, Some(4));
}

#[test]
fn terminal_settlement_is_clean_while_irreversible_pause_is_flagged() {
    let settlement = vec![
        (
            "stateA()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 0);
                emit_sstore(asm, 0, 1);
                end_stop(asm);
            }),
        ),
        (
            "stateB()",
            body_fn(|asm| {
                emit_require_eq(asm, 0, 1);
                emit_sstore(asm, 0, 2);
                end_stop(asm);
            }),
        ),
    ];
    let settlement_report = analyze_contract(&build_contract(settlement));
    assert!(
        settlement_report.findings.is_empty(),
        "terminal settlement false positive: {:?}",
        settlement_report.findings
    );
    let settlement_fsm = settlement_report
        .fsm
        .iter()
        .find(|summary| summary.slot == "0x0")
        .expect("settlement FSM");
    assert_eq!(settlement_fsm.declared_states, vec![0, 1, 2]);

    let irreversible = vec![
        ("pause()", body_pause(true)),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        ("balanceOf(address)", body_balance_of()),
    ];
    let pause_report = analyze_contract(&build_contract(irreversible));
    let findings = pause_report.findings_of(FindingKind::IrreversibleOrUnreachableFsmState);
    assert_eq!(findings.len(), 1, "findings: {:?}", pause_report.findings);
    assert_eq!(findings[0].slot.as_deref(), Some("0x1"));
    assert_eq!(findings[0].selector.as_deref(), Some(SEL_PAUSE));
    assert_eq!(findings[0].state, Some(1));
}

#[test]
fn inverted_and_nondominating_pause_guards_are_true_positives() {
    let fork_selector = selector_string("forkMutator()");
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        ("balanceOf(address)", body_balance_of()),
        (
            "invertedMutator()",
            body_fn(|asm| {
                emit_inverted_pause_guard(asm, PAUSE_SLOT);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                end_stop(asm);
            }),
        ),
        (
            "postStoreMutator()",
            body_fn(|asm| {
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                emit_when_not_paused(asm, PAUSE_SLOT);
                end_stop(asm);
            }),
        ),
        (
            "forkMutator()",
            body_fn(|asm| {
                let guarded = asm.new_label();
                let end = asm.new_label();
                asm.push_u8(4);
                asm.op(0x35); // CALLDATALOAD(4)
                asm.push_label(guarded);
                asm.op(0x57);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                asm.jump(end);
                asm.bind(guarded);
                asm.op(0x5b);
                emit_when_not_paused(asm, PAUSE_SLOT);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                asm.bind(end);
                asm.op(0x5b);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let mut flagged: Vec<String> = report
        .findings_of(FindingKind::PauseGuardCoverageGap)
        .into_iter()
        .filter_map(|finding| finding.selector.clone())
        .collect();
    flagged.sort();
    let mut expected = vec![
        "0x2f83b80f".to_string(),
        "0x108348a7".to_string(),
        fork_selector,
    ];
    expected.sort();
    assert_eq!(flagged, expected, "findings: {:?}", report.findings);
}

#[test]
fn vyper_and_solidity_mapping_read_write_are_not_dead_and_interfere() {
    let entries = vec![
        (
            "deposit()",
            body_fn(|asm| {
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                end_stop(asm);
            }),
        ),
        ("balanceOf(address)", body_balance_of()),
        (
            "writeMapped()",
            body_fn(|asm| {
                emit_mapping_write_const(asm, 4, MappingOrder::Vyper, false, 1);
                end_stop(asm);
            }),
        ),
        (
            "readMapped()",
            body_fn(|asm| {
                emit_mapping_read(asm, 4, MappingOrder::Vyper, false);
                end_stop(asm);
            }),
        ),
        (
            "writeDead()",
            body_fn(|asm| {
                emit_mapping_write_const(asm, 5, MappingOrder::Vyper, false, 1);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    assert!(
        report
            .function_row("0x4148bcce")
            .unwrap()
            .writes
            .contains(&"mapping:vyper:0x4".to_string())
    );
    assert!(
        report
            .function_row("0xae3ee8af")
            .unwrap()
            .reads
            .contains(&"mapping:vyper:0x4".to_string())
    );

    let dead = report.findings_of(FindingKind::WriteOnlyDeadStorageSlot);
    assert_eq!(dead.len(), 1, "dead findings: {dead:?}");
    assert_eq!(dead[0].slot.as_deref(), Some("mapping:0x5"));

    let solidity_pair = report
        .conflicts
        .iter()
        .find(|pair| {
            (pair.a == "0xd0e30db0" && pair.b == "0x70a08231")
                || (pair.a == "0x70a08231" && pair.b == "0xd0e30db0")
        })
        .expect("Solidity mapping read/write conflict");
    assert!(solidity_pair.read_write);
    assert!(!solidity_pair.write_write);
    assert!(
        solidity_pair
            .read_write_slots
            .contains(&"mapping:0x2".to_string())
    );

    let vyper_pair = report
        .conflicts
        .iter()
        .find(|pair| {
            (pair.a == "0x4148bcce" && pair.b == "0xae3ee8af")
                || (pair.a == "0xae3ee8af" && pair.b == "0x4148bcce")
        })
        .expect("Vyper mapping read/write conflict");
    assert!(vyper_pair.read_write);
    assert!(!vyper_pair.write_write);
    assert!(
        vyper_pair
            .read_write_slots
            .contains(&"mapping:0x4".to_string())
    );

    let index = |selector: &str| {
        report
            .matrix
            .functions
            .iter()
            .position(|candidate| candidate == selector)
            .unwrap()
    };
    assert!(report.matrix.cells[index("0x4148bcce")][index("0xae3ee8af")].read_write);
}

#[test]
fn tstore_only_function_is_not_dead_persistent_storage() {
    let entries = vec![
        (
            "writeTransient()",
            body_fn(|asm| {
                emit_tstore(asm, 9, 1);
                end_stop(asm);
            }),
        ),
        (
            "writeSlot()",
            body_fn(|asm| {
                emit_sstore(asm, 0, 1);
                end_stop(asm);
            }),
        ),
        (
            "readTransient()",
            body_fn(|asm| {
                emit_tload_pop(asm, 0);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let dead = report.findings_of(FindingKind::WriteOnlyDeadStorageSlot);
    assert_eq!(dead.len(), 1, "dead findings: {dead:?}");
    assert_eq!(dead[0].slot.as_deref(), Some("0x0"));
    assert!(report.function_row("0x3ae6e931").unwrap().writes.is_empty());
    assert!(report.function_row("0xee412300").unwrap().reads.is_empty());
}

#[test]
fn only_owner_admin_recovery_is_exempt_but_unprotected_mutator_is_flagged() {
    let rescue_selector = selector_string("rescueTokens()");
    let sweep_selector = selector_string("publicSweep()");
    let entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        ("balanceOf(address)", body_balance_of()),
        (
            "rescueTokens()",
            body_fn(|asm| {
                emit_only_owner(asm, 8);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, false, 1);
                end_stop(asm);
            }),
        ),
        (
            "publicSweep()",
            body_fn(|asm| {
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, false, 1);
                end_stop(asm);
            }),
        ),
    ];
    let report = analyze_contract(&build_contract(entries));
    let gaps = report.findings_of(FindingKind::PauseGuardCoverageGap);
    assert_eq!(gaps.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(gaps[0].selector.as_deref(), Some(sweep_selector.as_str()));
    assert_ne!(gaps[0].selector.as_deref(), Some(rescue_selector.as_str()));
    assert_eq!(
        report.function_row(&rescue_selector).unwrap().mutability,
        EffectiveMutability::Mutating
    );
    assert_eq!(
        report.function_row(&sweep_selector).unwrap().mutability,
        EffectiveMutability::Mutating
    );
}

#[test]
fn direct_sload_jumpi_revert_guard_polarity_is_precise() {
    let accepted_entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        ("balanceOf(address)", body_balance_of()),
        (
            "guardCall()",
            body_fn(|asm| {
                let revert = asm.new_label();
                emit_sload(asm, PAUSE_SLOT);
                asm.push_label(revert);
                asm.op(0x57); // SLOAD != 0 -> revert; fallthrough is whenNotPaused
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                end_stop(asm);
                asm.bind(revert);
                asm.op(0x5b);
                asm.push0();
                asm.push0();
                asm.op(0xfd);
            }),
        ),
    ];
    let accepted = analyze_contract(&build_contract(accepted_entries));
    assert!(
        accepted
            .findings_of(FindingKind::PauseGuardCoverageGap)
            .is_empty(),
        "direct SLOAD JUMPI revert guard false positive: {:?}",
        accepted.findings
    );

    let inverted_entries = vec![
        ("pause()", body_pause(true)),
        ("unpause()", body_unpause()),
        ("deposit()", body_deposit(PauseGuardKind::WhenNotPaused)),
        ("withdraw(uint256)", body_withdraw()),
        ("balanceOf(address)", body_balance_of()),
        (
            "guardCall()",
            body_fn(|asm| {
                let ok = asm.new_label();
                emit_sload(asm, PAUSE_SLOT);
                asm.push_label(ok);
                asm.op(0x57); // SLOAD != 0 -> jump to mutation (inverted polarity)
                asm.push0();
                asm.push0();
                asm.op(0xfd);
                asm.bind(ok);
                asm.op(0x5b);
                emit_mapping_write_const(asm, BALANCE_BASE, MappingOrder::Solidity, true, 1);
                end_stop(asm);
            }),
        ),
    ];
    let inverted = analyze_contract(&build_contract(inverted_entries));
    let gaps = inverted.findings_of(FindingKind::PauseGuardCoverageGap);
    assert_eq!(gaps.len(), 1, "findings: {:?}", inverted.findings);
    assert_eq!(gaps[0].selector.as_deref(), Some("0x17e9a736"));
}
