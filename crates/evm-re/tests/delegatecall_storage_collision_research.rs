//! Stage-3 storage-collision research prototype.
//!
//! Standalone integration test module that intentionally avoids touching `crates/evm-re/src/`.
//! It reuses the public disassembler, CFG, metadata stripper, proxy detector, dispatcher
//! analyzer, and symbolic storage access-kind types from `evm_re`.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::ir::StorageAccessKind;
use evm_re::metadata::strip_metadata;
use evm_re::proxy::{ProxyKind, detect_proxy};
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tiny_keccak::{Hasher, Keccak};

type Word = [u8; 32];

const EIP1967_IMPL_SLOT_HEX: &str =
    "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT_HEX: &str =
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const EIP1967_ADMIN_SLOT_HEX: &str =
    "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1822_PROXIABLE_SLOT_HEX: &str =
    "c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";
const ZEPPELINOS_IMPL_SLOT_HEX: &str =
    "7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const ZEPPELINOS_ADMIN_SLOT_HEX: &str =
    "10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Critical,
    Warning,
    Info,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    Safe,
    Warning,
    Critical,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Verdict::Safe => "Safe",
            Verdict::Warning => "Warning",
            Verdict::Critical => "Critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SlotKind {
    Scalar,
    Mapping,
    DynamicArray,
    Packed,
    Namespaced,
    Reserved,
}

impl SlotKind {
    fn as_str(self) -> &'static str {
        match self {
            SlotKind::Scalar => "scalar",
            SlotKind::Mapping => "mapping",
            SlotKind::DynamicArray => "dynamic_array",
            SlotKind::Packed => "packed",
            SlotKind::Namespaced => "namespaced",
            SlotKind::Reserved => "reserved",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SlotSummary {
    slot: String,
    kind: SlotKind,
    access: StorageAccessKind,
    pcs: Vec<usize>,
    selectors: Vec<String>,
    bit_masks: Vec<String>,
    shifts: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserved_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecoveredLayout {
    proxy_kind: ProxyKind,
    has_delegatecall: bool,
    slots: Vec<SlotSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    severity: Severity,
    code: String,
    slot: String,
    message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    left_contract: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    right_contract: Option<String>,
    left_pcs: Vec<usize>,
    right_pcs: Vec<usize>,
    left_selectors: Vec<String>,
    right_selectors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DiagnosticReport {
    analysis: String,
    contracts: Vec<String>,
    verdict: Verdict,
    summary: String,
    findings: Vec<Finding>,
}

impl DiagnosticReport {
    fn new(analysis: &str, contracts: Vec<String>, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.slot.cmp(&b.slot))
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.left_contract.cmp(&b.left_contract))
                .then_with(|| a.right_contract.cmp(&b.right_contract))
                .then_with(|| a.left_pcs.cmp(&b.left_pcs))
                .then_with(|| a.right_pcs.cmp(&b.right_pcs))
                .then_with(|| a.message.cmp(&b.message))
        });
        findings.dedup();
        let verdict = if findings.iter().any(|f| f.severity == Severity::Critical) {
            Verdict::Critical
        } else if findings.iter().any(|f| f.severity == Severity::Warning) {
            Verdict::Warning
        } else {
            Verdict::Safe
        };
        let summary = render_summary(analysis, &contracts, verdict, &findings);
        Self {
            analysis: analysis.to_string(),
            contracts,
            verdict,
            summary,
            findings,
        }
    }

    fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

fn render_summary(
    analysis: &str,
    contracts: &[String],
    verdict: Verdict,
    findings: &[Finding],
) -> String {
    let critical = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let warning = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let info = findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();
    let mut out = String::new();
    out.push_str(&format!("analysis: {analysis}\n"));
    out.push_str(&format!(
        "contracts: {}\n",
        if contracts.is_empty() {
            "(none)".to_string()
        } else {
            contracts.join(", ")
        }
    ));
    out.push_str(&format!(
        "verdict: {} ({} critical, {} warning, {} info)\n",
        verdict.as_str(),
        critical,
        warning,
        info
    ));
    if findings.is_empty() {
        out.push_str("result: Safe — no storage-slot collisions detected\n");
        return out;
    }
    for finding in findings {
        let left = finding.left_contract.as_deref().unwrap_or("-");
        let right = finding.right_contract.as_deref();
        let contracts_part = match right {
            Some(r) => format!("{left} vs {r}"),
            None => left.to_string(),
        };
        out.push_str(&format!(
            "- [{}] {} {} slot {} ({}; pcs: {:?}/{:?})\n",
            finding.severity.as_str(),
            finding.code,
            contracts_part,
            finding.slot,
            finding.message,
            finding.left_pcs,
            finding.right_pcs
        ));
    }
    out
}

fn word_zero() -> Word {
    [0u8; 32]
}

fn word_from_u64(value: u64) -> Word {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

fn word_from_hex(hex_str: &str) -> Word {
    let clean = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .unwrap_or(hex_str);
    let bytes = hex::decode(clean).expect("valid hex constant");
    let mut out = [0u8; 32];
    if bytes.len() <= 32 {
        out[32 - bytes.len()..].copy_from_slice(&bytes);
    }
    out
}

fn word_to_hex(word: &Word) -> String {
    format!("0x{}", hex::encode(word))
}

fn word_to_u64(word: &Word) -> Option<u64> {
    if word[..24].iter().all(|b| *b == 0) {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&word[24..]);
        Some(u64::from_be_bytes(buf))
    } else {
        None
    }
}

fn word_add(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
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

fn word_or(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn word_xor(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn reserved_name_for_word(word: &Word) -> Option<&'static str> {
    let encoded = hex::encode(word);
    match encoded.as_str() {
        EIP1967_IMPL_SLOT_HEX => Some("eip1967_implementation"),
        EIP1967_BEACON_SLOT_HEX => Some("eip1967_beacon"),
        EIP1967_ADMIN_SLOT_HEX => Some("eip1967_admin"),
        EIP1822_PROXIABLE_SLOT_HEX => Some("eip1822_proxiable"),
        ZEPPELINOS_IMPL_SLOT_HEX => Some("zeppelinos_implementation"),
        ZEPPELINOS_ADMIN_SLOT_HEX => Some("zeppelinos_admin"),
        _ => None,
    }
}

fn classify_constant_slot(word: &Word) -> (SlotKind, Option<String>) {
    if let Some(name) = reserved_name_for_word(word) {
        return (SlotKind::Reserved, Some(name.to_string()));
    }
    // ERC-7201 namespaced slots are masked with ~0xff and are full-width hashes.
    if word[..16].iter().any(|b| *b != 0) && word[31] == 0 {
        return (SlotKind::Namespaced, None);
    }
    (SlotKind::Scalar, None)
}

fn is_write(access: &StorageAccessKind) -> bool {
    matches!(
        access,
        StorageAccessKind::Write | StorageAccessKind::ReadWrite
    )
}

fn merge_access(a: &StorageAccessKind, b: &StorageAccessKind) -> StorageAccessKind {
    match (a, b) {
        (StorageAccessKind::Read, StorageAccessKind::Read) => StorageAccessKind::Read,
        (StorageAccessKind::Write, StorageAccessKind::Write) => StorageAccessKind::Write,
        _ => StorageAccessKind::ReadWrite,
    }
}

#[derive(Debug, Clone)]
enum Expr {
    Word(Word),
    Mapping {
        base: Word,
    },
    DynamicArray {
        base: Word,
    },
    Loaded {
        access_id: Option<usize>,
    },
    Bin {
        op: &'static str,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Unknown,
}

#[derive(Debug, Clone)]
struct RawAccess {
    slot: String,
    kind: SlotKind,
    access: StorageAccessKind,
    pc: usize,
    selector: Option<String>,
    masks: BTreeSet<Word>,
    shifts: BTreeSet<u8>,
    reserved_name: Option<String>,
}

struct Simulator<'a> {
    records: Vec<RawAccess>,
    pc_to_selector: &'a BTreeMap<usize, String>,
}

impl<'a> Simulator<'a> {
    fn new(pc_to_selector: &'a BTreeMap<usize, String>) -> Self {
        Self {
            records: Vec::new(),
            pc_to_selector,
        }
    }

    fn add_mask_to_loaded(&mut self, expr: &Expr, mask: &Word) {
        let mut ids = BTreeSet::new();
        collect_loaded_ids(expr, &mut ids);
        for id in ids {
            if let Some(record) = self.records.get_mut(id) {
                record.masks.insert(*mask);
            }
        }
    }

    fn add_shift_to_loaded(&mut self, expr: &Expr, shift: u8) {
        let mut ids = BTreeSet::new();
        collect_loaded_ids(expr, &mut ids);
        for id in ids {
            if let Some(record) = self.records.get_mut(id) {
                record.shifts.insert(shift);
            }
        }
    }

    fn record_slot(
        &mut self,
        slot_expr: &Expr,
        access: StorageAccessKind,
        pc: usize,
        masks: BTreeSet<Word>,
        shifts: BTreeSet<u8>,
    ) -> Option<usize> {
        let (base, kind, reserved_name) = match slot_expr {
            Expr::Word(word) => {
                let (kind, name) = classify_constant_slot(word);
                (*word, kind, name)
            }
            Expr::Mapping { base } => (*base, SlotKind::Mapping, None),
            Expr::DynamicArray { base } => (*base, SlotKind::DynamicArray, None),
            _ => return None,
        };
        let id = self.records.len();
        self.records.push(RawAccess {
            slot: word_to_hex(&base),
            kind,
            access,
            pc,
            selector: self.pc_to_selector.get(&pc).cloned(),
            masks,
            shifts,
            reserved_name,
        });
        Some(id)
    }

    fn simulate_block(&mut self, insns: &[Instruction], block: &evm_re::cfg::BasicBlock) {
        let mut stack: Vec<Expr> = Vec::new();
        let mut mem: BTreeMap<u64, Expr> = BTreeMap::new();

        for insn in &insns[block.insn_start..block.insn_end] {
            let byte = insn.opcode.byte;
            match byte {
                0x5f => stack.push(Expr::Word(word_zero())),
                0x60..=0x7f => {
                    if let Some(word) = insn.imm_as_word32() {
                        stack.push(Expr::Word(word));
                    } else {
                        stack.push(Expr::Unknown);
                    }
                }
                0x80..=0x8f => {
                    let depth = usize::from(byte - 0x80);
                    if stack.len() > depth {
                        let value = stack[stack.len() - 1 - depth].clone();
                        stack.push(value);
                    } else {
                        stack.push(Expr::Unknown);
                    }
                }
                0x90..=0x9f => {
                    let depth = usize::from(byte - 0x90 + 1);
                    if stack.len() > depth {
                        let top = stack.len() - 1;
                        stack.swap(top, top - depth);
                    }
                }
                0x50 => {
                    let _ = stack.pop();
                }
                0x52 => {
                    let off = pop_expr(&mut stack);
                    let value = pop_expr(&mut stack);
                    if let Expr::Word(off_word) = off
                        && let Some(offset) = word_to_u64(&off_word)
                    {
                        mem.insert(offset, value);
                    }
                }
                0x51 => {
                    let off = pop_expr(&mut stack);
                    if let Expr::Word(off_word) = off
                        && let Some(offset) = word_to_u64(&off_word)
                    {
                        stack.push(mem.get(&offset).cloned().unwrap_or(Expr::Unknown));
                    } else {
                        stack.push(Expr::Unknown);
                    }
                }
                0x20 => {
                    let off = pop_expr(&mut stack);
                    let size = pop_expr(&mut stack);
                    let off_u64 = match &off {
                        Expr::Word(w) => word_to_u64(w),
                        _ => None,
                    };
                    let size_u64 = match &size {
                        Expr::Word(w) => word_to_u64(w),
                        _ => None,
                    };
                    if off_u64 == Some(0) && size_u64 == Some(0x40) {
                        let base_at_20 = match mem.get(&0x20) {
                            Some(Expr::Word(w)) => Some(*w),
                            _ => None,
                        };
                        let base_at_00 = match mem.get(&0x0) {
                            Some(Expr::Word(w)) => Some(*w),
                            _ => None,
                        };
                        if let Some(base) = base_at_20.or(base_at_00) {
                            stack.push(Expr::Mapping { base });
                        } else {
                            stack.push(Expr::Unknown);
                        }
                    } else if off_u64 == Some(0) && size_u64 == Some(0x20) {
                        let base_at_00 = match mem.get(&0x0) {
                            Some(Expr::Word(w)) => Some(*w),
                            _ => None,
                        };
                        if let Some(base) = base_at_00 {
                            stack.push(Expr::DynamicArray { base });
                        } else {
                            stack.push(Expr::Unknown);
                        }
                    } else {
                        stack.push(Expr::Unknown);
                    }
                }
                0x54 => {
                    let slot_expr = pop_expr(&mut stack);
                    let access_id = self.record_slot(
                        &slot_expr,
                        StorageAccessKind::Read,
                        insn.pc,
                        BTreeSet::new(),
                        BTreeSet::new(),
                    );
                    stack.push(Expr::Loaded { access_id });
                }
                0x55 => {
                    let slot_expr = pop_expr(&mut stack);
                    let value_expr = pop_expr(&mut stack);
                    let mut masks = BTreeSet::new();
                    let mut shifts = BTreeSet::new();
                    let mut loaded_ids = BTreeSet::new();
                    collect_pack_hints(&value_expr, &mut masks, &mut shifts, &mut loaded_ids);
                    for id in loaded_ids {
                        if let Some(record) = self.records.get_mut(id) {
                            record.masks.extend(masks.iter().copied());
                            record.shifts.extend(shifts.iter().copied());
                        }
                    }
                    let _ = self.record_slot(
                        &slot_expr,
                        StorageAccessKind::Write,
                        insn.pc,
                        masks,
                        shifts,
                    );
                }
                0x16 => {
                    // AND
                    let a = pop_expr(&mut stack);
                    let b = pop_expr(&mut stack);
                    let mask = match (&a, &b) {
                        (Expr::Word(wa), Expr::Word(_)) => Some(*wa),
                        (Expr::Word(wa), _) => Some(*wa),
                        (_, Expr::Word(wb)) => Some(*wb),
                        _ => None,
                    };
                    if let Some(mask_word) = mask {
                        self.add_mask_to_loaded(&a, &mask_word);
                        self.add_mask_to_loaded(&b, &mask_word);
                    }
                    stack.push(make_bin("AND", a, b));
                }
                0x17 | 0x18 => {
                    let op = if byte == 0x17 { "OR" } else { "XOR" };
                    let a = pop_expr(&mut stack);
                    let b = pop_expr(&mut stack);
                    let folded = match (&a, &b) {
                        (Expr::Word(wa), Expr::Word(wb)) => {
                            if byte == 0x17 {
                                Some(Expr::Word(word_or(wa, wb)))
                            } else {
                                Some(Expr::Word(word_xor(wa, wb)))
                            }
                        }
                        _ => None,
                    };
                    stack.push(folded.unwrap_or_else(|| make_bin(op, a, b)));
                }
                0x1b | 0x1c => {
                    let op = if byte == 0x1b { "SHL" } else { "SHR" };
                    let shift_expr = pop_expr(&mut stack);
                    let value_expr = pop_expr(&mut stack);
                    if let Expr::Word(shift_word) = &shift_expr
                        && let Some(shift) = word_to_u64(shift_word)
                        && let Ok(shift_u8) = u8::try_from(shift)
                    {
                        self.add_shift_to_loaded(&value_expr, shift_u8);
                    }
                    stack.push(make_bin(op, shift_expr, value_expr));
                }
                0x01 | 0x02 | 0x03 | 0x04 | 0x06 => {
                    let op = match byte {
                        0x01 => "ADD",
                        0x02 => "MUL",
                        0x03 => "SUB",
                        0x04 => "DIV",
                        _ => "MOD",
                    };
                    let a = pop_expr(&mut stack);
                    let b = pop_expr(&mut stack);
                    if byte == 0x01 {
                        if let Expr::Mapping { base } = &a
                            && matches!(&b, Expr::Word(_))
                        {
                            stack.push(Expr::Mapping { base: *base });
                            continue;
                        }
                        if let Expr::Mapping { base } = &b
                            && matches!(&a, Expr::Word(_))
                        {
                            stack.push(Expr::Mapping { base: *base });
                            continue;
                        }
                        if let Expr::DynamicArray { base } = &a
                            && matches!(&b, Expr::Word(_))
                        {
                            stack.push(Expr::DynamicArray { base: *base });
                            continue;
                        }
                        if let Expr::DynamicArray { base } = &b
                            && matches!(&a, Expr::Word(_))
                        {
                            stack.push(Expr::DynamicArray { base: *base });
                            continue;
                        }
                    }
                    let folded = match (&a, &b) {
                        (Expr::Word(wa), Expr::Word(wb)) => {
                            let value = match byte {
                                0x01 => word_add(wa, wb),
                                0x02 => {
                                    // Only fold small multiplication results to avoid big-int code.
                                    if let (Some(x), Some(y)) = (word_to_u64(wa), word_to_u64(wb)) {
                                        word_from_u64(x.wrapping_mul(y))
                                    } else {
                                        stack.push(make_bin(op, a.clone(), b.clone()));
                                        continue;
                                    }
                                }
                                0x03 => word_sub(wa, wb),
                                0x04 => {
                                    if let (Some(x), Some(y)) = (word_to_u64(wa), word_to_u64(wb)) {
                                        x.checked_div(y)
                                            .map(word_from_u64)
                                            .unwrap_or_else(word_zero)
                                    } else {
                                        stack.push(make_bin(op, a.clone(), b.clone()));
                                        continue;
                                    }
                                }
                                _ => {
                                    if let (Some(x), Some(y)) = (word_to_u64(wa), word_to_u64(wb)) {
                                        x.checked_rem(y)
                                            .map(word_from_u64)
                                            .unwrap_or_else(word_zero)
                                    } else {
                                        stack.push(make_bin(op, a.clone(), b.clone()));
                                        continue;
                                    }
                                }
                            };
                            Some(Expr::Word(value))
                        }
                        _ => None,
                    };
                    stack.push(folded.unwrap_or_else(|| make_bin(op, a, b)));
                }
                _ => {
                    for _ in 0..insn.opcode.inputs {
                        let _ = stack.pop();
                    }
                    for _ in 0..insn.opcode.outputs {
                        stack.push(Expr::Unknown);
                    }
                }
            }
        }
    }
}

fn make_bin(op: &'static str, lhs: Expr, rhs: Expr) -> Expr {
    Expr::Bin {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn pop_expr(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

fn collect_loaded_ids(expr: &Expr, out: &mut BTreeSet<usize>) {
    match expr {
        Expr::Loaded {
            access_id: Some(id),
        } => {
            out.insert(*id);
        }
        Expr::Bin { lhs, rhs, .. } => {
            collect_loaded_ids(lhs, out);
            collect_loaded_ids(rhs, out);
        }
        _ => {}
    }
}

fn collect_pack_hints(
    expr: &Expr,
    masks: &mut BTreeSet<Word>,
    shifts: &mut BTreeSet<u8>,
    loaded_ids: &mut BTreeSet<usize>,
) {
    match expr {
        Expr::Loaded {
            access_id: Some(id),
        } => {
            loaded_ids.insert(*id);
        }
        Expr::Bin { op, lhs, rhs } => {
            if *op == "AND" {
                match (lhs.as_ref(), rhs.as_ref()) {
                    (Expr::Word(wa), Expr::Word(_)) => {
                        masks.insert(*wa);
                    }
                    (Expr::Word(wa), _) => {
                        masks.insert(*wa);
                    }
                    (_, Expr::Word(wb)) => {
                        masks.insert(*wb);
                    }
                    _ => {}
                }
            } else if (*op == "SHL" || *op == "SHR")
                && let Expr::Word(shift_word) = lhs.as_ref()
                && let Some(shift) = word_to_u64(shift_word)
                && let Ok(shift_u8) = u8::try_from(shift)
            {
                shifts.insert(shift_u8);
            }
            collect_pack_hints(lhs, masks, shifts, loaded_ids);
            collect_pack_hints(rhs, masks, shifts, loaded_ids);
        }
        _ => {}
    }
}

fn build_pc_selector_map(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    dispatch: &evm_re::selector::DispatchAnalysis,
) -> BTreeMap<usize, String> {
    let mut map = BTreeMap::new();
    for function in &dispatch.functions {
        let reachable = cfg.reachable_from(function.entry_pc, 4_096);
        for block_pc in reachable {
            if let Some(block) = cfg.blocks.get(&block_pc) {
                for insn in &insns[block.insn_start..block.insn_end] {
                    map.entry(insn.pc)
                        .or_insert_with(|| function.selector.clone());
                }
            }
        }
    }
    map
}

#[derive(Debug)]
struct SlotAgg {
    kinds: BTreeSet<SlotKind>,
    access: StorageAccessKind,
    pcs: BTreeSet<usize>,
    selectors: BTreeSet<String>,
    masks: BTreeSet<Word>,
    shifts: BTreeSet<u8>,
    reserved_name: Option<String>,
}

fn aggregate_slots(records: Vec<RawAccess>) -> Vec<SlotSummary> {
    let mut aggregated: BTreeMap<String, SlotAgg> = BTreeMap::new();
    for record in records {
        let entry = aggregated
            .entry(record.slot.clone())
            .or_insert_with(|| SlotAgg {
                kinds: BTreeSet::new(),
                access: record.access.clone(),
                pcs: BTreeSet::new(),
                selectors: BTreeSet::new(),
                masks: BTreeSet::new(),
                shifts: BTreeSet::new(),
                reserved_name: record.reserved_name.clone(),
            });
        entry.kinds.insert(record.kind);
        entry.access = merge_access(&entry.access, &record.access);
        entry.pcs.insert(record.pc);
        if let Some(selector) = record.selector {
            entry.selectors.insert(selector);
        }
        entry.masks.extend(record.masks);
        entry.shifts.extend(record.shifts);
        if entry.reserved_name.is_none() {
            entry.reserved_name = record.reserved_name;
        }
    }

    aggregated
        .into_iter()
        .map(|(slot, agg)| {
            let kind = if agg.kinds.contains(&SlotKind::Reserved) {
                SlotKind::Reserved
            } else if agg.kinds.contains(&SlotKind::Mapping) {
                SlotKind::Mapping
            } else if agg.kinds.contains(&SlotKind::DynamicArray) {
                SlotKind::DynamicArray
            } else if agg.kinds.contains(&SlotKind::Namespaced) {
                SlotKind::Namespaced
            } else if !agg.masks.is_empty() || !agg.shifts.is_empty() {
                SlotKind::Packed
            } else {
                SlotKind::Scalar
            };
            SlotSummary {
                slot,
                kind,
                access: agg.access,
                pcs: agg.pcs.into_iter().collect(),
                selectors: agg.selectors.into_iter().collect(),
                bit_masks: agg.masks.iter().map(word_to_hex).collect(),
                shifts: agg.shifts.into_iter().collect(),
                reserved_name: agg.reserved_name,
            }
        })
        .collect()
}

fn recover_storage_layout(raw_bytecode: &[u8]) -> RecoveredLayout {
    let (exec, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let proxy_info = detect_proxy(raw_bytecode, &insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);
    let pc_to_selector = build_pc_selector_map(&insns, &cfg, &dispatch);
    let mut simulator = Simulator::new(&pc_to_selector);
    for block in cfg.blocks.values() {
        simulator.simulate_block(&insns, block);
    }
    let slots = aggregate_slots(simulator.records);
    RecoveredLayout {
        proxy_kind: proxy_info.kind,
        has_delegatecall: proxy_info.has_delegatecall,
        slots,
    }
}

fn make_finding(
    severity: Severity,
    code: &str,
    slot: &str,
    message: String,
    left: (&str, Option<&SlotSummary>),
    right: Option<(&str, Option<&SlotSummary>)>,
) -> Finding {
    let (left_contract, left_slot) = left;
    let (right_contract, right_slot) = match right {
        Some((label, slot)) => (Some(label.to_string()), slot),
        None => (None, None),
    };
    Finding {
        severity,
        code: code.to_string(),
        slot: slot.to_string(),
        message,
        left_contract: Some(left_contract.to_string()),
        right_contract,
        left_pcs: left_slot.map(|s| s.pcs.clone()).unwrap_or_default(),
        left_selectors: left_slot.map(|s| s.selectors.clone()).unwrap_or_default(),
        right_pcs: right_slot.map(|s| s.pcs.clone()).unwrap_or_default(),
        right_selectors: right_slot.map(|s| s.selectors.clone()).unwrap_or_default(),
    }
}

fn format_access(access: &StorageAccessKind) -> &'static str {
    match access {
        StorageAccessKind::Read => "read",
        StorageAccessKind::Write => "write",
        StorageAccessKind::ReadWrite => "read/write",
    }
}

fn layout_map(layout: &RecoveredLayout) -> BTreeMap<&str, &SlotSummary> {
    layout
        .slots
        .iter()
        .map(|slot| (slot.slot.as_str(), slot))
        .collect()
}

fn parse_slot_u64(slot: &str) -> Option<u64> {
    let hex_part = slot.strip_prefix("0x")?;
    if hex_part.len() != 64 {
        return None;
    }
    if !hex_part[..48].bytes().all(|b| b == b'0') {
        return None;
    }
    u64::from_str_radix(&hex_part[48..], 16).ok()
}

fn analyze_proxy_collision(
    proxy_bytecode: &[u8],
    implementation_bytecode: &[u8],
) -> DiagnosticReport {
    let proxy = recover_storage_layout(proxy_bytecode);
    let implementation = recover_storage_layout(implementation_bytecode);
    let proxy_map = layout_map(&proxy);
    let impl_map = layout_map(&implementation);
    let mut findings = Vec::new();

    for slot in &implementation.slots {
        if slot.kind == SlotKind::Reserved && is_write(&slot.access) {
            let reserved = slot.reserved_name.as_deref().unwrap_or("reserved_proxy");
            let proxy_slot = proxy_map.get(slot.slot.as_str()).copied();
            findings.push(make_finding(
                Severity::Critical,
                "reserved_slot_write",
                &slot.slot,
                format!(
                    "implementation {} writes reserved proxy slot {}",
                    format_access(&slot.access),
                    reserved
                ),
                ("proxy", proxy_slot),
                Some(("implementation", Some(slot))),
            ));
        }
    }

    for proxy_slot in &proxy.slots {
        let Some(impl_slot) = impl_map.get(proxy_slot.slot.as_str()).copied() else {
            continue;
        };
        if impl_slot.kind == SlotKind::Reserved
            && is_write(&impl_slot.access)
            && proxy_slot.kind == SlotKind::Reserved
        {
            // Already reported as reserved_slot_write above.
            continue;
        }
        let proxy_writes = is_write(&proxy_slot.access);
        let impl_writes = is_write(&impl_slot.access);
        let (severity, code, kind_text) = if proxy_writes || impl_writes {
            (
                Severity::Critical,
                "proxy_slot_collision",
                "write collision",
            )
        } else {
            (
                Severity::Warning,
                "proxy_slot_collision_readonly",
                "read-only overlap",
            )
        };
        findings.push(make_finding(
            severity,
            code,
            &proxy_slot.slot,
            format!(
                "{}: proxy {} ({}) overlaps implementation {} ({})",
                kind_text,
                format_access(&proxy_slot.access),
                proxy_slot.kind.as_str(),
                format_access(&impl_slot.access),
                impl_slot.kind.as_str()
            ),
            ("proxy", Some(proxy_slot)),
            Some(("implementation", Some(impl_slot))),
        ));
    }

    DiagnosticReport::new(
        "proxy_vs_implementation_storage_collision",
        vec!["proxy".to_string(), "implementation".to_string()],
        findings,
    )
}

fn analyze_upgrade(v1_bytecode: &[u8], v2_bytecode: &[u8]) -> DiagnosticReport {
    let v1 = recover_storage_layout(v1_bytecode);
    let v2 = recover_storage_layout(v2_bytecode);
    let v1_map = layout_map(&v1);
    let v2_map = layout_map(&v2);
    let mut findings = Vec::new();

    // Reserved-slot writes added by v2 are always a critical finding.
    for slot in &v2.slots {
        if slot.kind == SlotKind::Reserved && is_write(&slot.access) {
            let reserved = slot.reserved_name.as_deref().unwrap_or("reserved_proxy");
            findings.push(make_finding(
                Severity::Critical,
                "reserved_slot_write",
                &slot.slot,
                format!("v2 writes reserved proxy slot {}", reserved),
                ("v1", v1_map.get(slot.slot.as_str()).copied()),
                Some(("v2", Some(slot))),
            ));
        }
    }

    let mut suppressed_removed = BTreeSet::new();
    let mut suppressed_new = BTreeSet::new();

    // ERC-7201 namespace shifts: pair missing v1 namespaces with new v2 namespaces.
    let old_namespaces: Vec<&SlotSummary> = v1
        .slots
        .iter()
        .filter(|s| s.kind == SlotKind::Namespaced && !v2_map.contains_key(s.slot.as_str()))
        .collect();
    let new_namespaces: Vec<&SlotSummary> = v2
        .slots
        .iter()
        .filter(|s| s.kind == SlotKind::Namespaced && !v1_map.contains_key(s.slot.as_str()))
        .collect();
    let mut used_new_namespaces = BTreeSet::new();
    for old_ns in &old_namespaces {
        if let Some(new_ns) = new_namespaces
            .iter()
            .find(|candidate| !used_new_namespaces.contains(candidate.slot.as_str()))
        {
            used_new_namespaces.insert(new_ns.slot.as_str());
            suppressed_removed.insert(old_ns.slot.clone());
            findings.push(make_finding(
                Severity::Warning,
                "shifted_namespace",
                &old_ns.slot,
                format!(
                    "ERC-7201 namespace slot moved from {} to {}",
                    old_ns.slot, new_ns.slot
                ),
                ("v1", Some(old_ns)),
                Some(("v2", Some(new_ns))),
            ));
        }
    }

    // Shifted mapping / dynamic-array base slots (e.g. inserted variable at a lower slot).
    let old_bases: Vec<&SlotSummary> = v1
        .slots
        .iter()
        .filter(|s| {
            matches!(s.kind, SlotKind::Mapping | SlotKind::DynamicArray)
                && v2_map
                    .get(s.slot.as_str())
                    .is_none_or(|other| other.kind != s.kind)
        })
        .collect();
    let new_bases: Vec<&SlotSummary> = v2
        .slots
        .iter()
        .filter(|s| {
            matches!(s.kind, SlotKind::Mapping | SlotKind::DynamicArray)
                && v1_map
                    .get(s.slot.as_str())
                    .is_none_or(|other| other.kind != s.kind)
        })
        .collect();
    let mut used_new_bases = BTreeSet::new();
    for old_base in &old_bases {
        if let Some(new_base) = new_bases.iter().find(|candidate| {
            candidate.kind == old_base.kind && !used_new_bases.contains(candidate.slot.as_str())
        }) {
            used_new_bases.insert(new_base.slot.as_str());
            if !v1_map.contains_key(new_base.slot.as_str()) {
                suppressed_new.insert(new_base.slot.clone());
            }
            if !v2_map.contains_key(old_base.slot.as_str()) {
                suppressed_removed.insert(old_base.slot.clone());
            }
            findings.push(make_finding(
                Severity::Warning,
                "shifted_base_slot",
                &old_base.slot,
                format!(
                    "{} base slot moved from {} to {}",
                    old_base.kind.as_str(),
                    old_base.slot,
                    new_base.slot
                ),
                ("v1", Some(old_base)),
                Some(("v2", Some(new_base))),
            ));
        }
    }

    let max_v1_numeric = v1
        .slots
        .iter()
        .filter_map(|slot| parse_slot_u64(&slot.slot))
        .max();

    for old_slot in &v1.slots {
        if let Some(new_slot) = v2_map.get(old_slot.slot.as_str()).copied() {
            if old_slot.kind != new_slot.kind {
                findings.push(make_finding(
                    Severity::Critical,
                    "kind_mismatch",
                    &old_slot.slot,
                    format!(
                        "slot kind changed from {} to {}",
                        old_slot.kind.as_str(),
                        new_slot.kind.as_str()
                    ),
                    ("v1", Some(old_slot)),
                    Some(("v2", Some(new_slot))),
                ));
            } else if old_slot.kind == SlotKind::Packed
                && (old_slot.bit_masks != new_slot.bit_masks || old_slot.shifts != new_slot.shifts)
            {
                findings.push(make_finding(
                    Severity::Critical,
                    "packed_mask_mismatch",
                    &old_slot.slot,
                    format!(
                        "packed masks/shifts changed: v1 masks={:?} shifts={:?}, v2 masks={:?} shifts={:?}",
                        old_slot.bit_masks,
                        old_slot.shifts,
                        new_slot.bit_masks,
                        new_slot.shifts
                    ),
                    ("v1", Some(old_slot)),
                    Some(("v2", Some(new_slot))),
                ));
            }
            if old_slot.access != new_slot.access {
                findings.push(make_finding(
                    Severity::Info,
                    "access_mode_changed",
                    &old_slot.slot,
                    format!(
                        "access mode changed from {} to {}",
                        format_access(&old_slot.access),
                        format_access(&new_slot.access)
                    ),
                    ("v1", Some(old_slot)),
                    Some(("v2", Some(new_slot))),
                ));
            }
        } else if !suppressed_removed.contains(&old_slot.slot) {
            let live = is_write(&old_slot.access)
                || matches!(
                    old_slot.kind,
                    SlotKind::Mapping
                        | SlotKind::DynamicArray
                        | SlotKind::Namespaced
                        | SlotKind::Reserved
                );
            let (severity, code) = if live {
                (Severity::Warning, "removed_live_slot")
            } else {
                (Severity::Info, "removed_slot")
            };
            findings.push(make_finding(
                severity,
                code,
                &old_slot.slot,
                format!(
                    "slot present in v1 ({}, {}) is absent in v2",
                    old_slot.kind.as_str(),
                    format_access(&old_slot.access)
                ),
                ("v1", Some(old_slot)),
                None,
            ));
        }
    }

    for new_slot in &v2.slots {
        if v1_map.contains_key(new_slot.slot.as_str()) || suppressed_new.contains(&new_slot.slot) {
            continue;
        }
        match new_slot.kind {
            SlotKind::Namespaced => {
                findings.push(make_finding(
                    Severity::Info,
                    "new_namespace",
                    &new_slot.slot,
                    "new ERC-7201 namespace added in v2".to_string(),
                    ("v1", None),
                    Some(("v2", Some(new_slot))),
                ));
            }
            SlotKind::Reserved => {
                if !is_write(&new_slot.access) {
                    findings.push(make_finding(
                        Severity::Info,
                        "new_reserved_slot",
                        &new_slot.slot,
                        "new reserved proxy slot accessed in v2".to_string(),
                        ("v1", None),
                        Some(("v2", Some(new_slot))),
                    ));
                }
            }
            _ => {
                let numeric = parse_slot_u64(&new_slot.slot);
                let appended = match (numeric, max_v1_numeric) {
                    (Some(value), Some(max_v1)) => value > max_v1,
                    (Some(_), None) => true,
                    _ => true,
                };
                if appended {
                    findings.push(make_finding(
                        Severity::Info,
                        "appended_slot",
                        &new_slot.slot,
                        format!(
                            "new {} variable appended at higher slot",
                            new_slot.kind.as_str()
                        ),
                        ("v1", None),
                        Some(("v2", Some(new_slot))),
                    ));
                } else {
                    findings.push(make_finding(
                        Severity::Warning,
                        "inserted_slot",
                        &new_slot.slot,
                        format!(
                            "new {} slot inserted at or below existing v1 layout range",
                            new_slot.kind.as_str()
                        ),
                        ("v1", None),
                        Some(("v2", Some(new_slot))),
                    ));
                }
            }
        }
    }

    // Selector-level slot shifts: the same function in v1 and v2 accesses different slots.
    let mut v1_by_selector: BTreeMap<String, BTreeMap<String, &SlotSummary>> = BTreeMap::new();
    let mut v2_by_selector: BTreeMap<String, BTreeMap<String, &SlotSummary>> = BTreeMap::new();
    for slot in &v1.slots {
        for selector in &slot.selectors {
            v1_by_selector
                .entry(selector.clone())
                .or_default()
                .insert(slot.slot.clone(), slot);
        }
    }
    for slot in &v2.slots {
        for selector in &slot.selectors {
            v2_by_selector
                .entry(selector.clone())
                .or_default()
                .insert(slot.slot.clone(), slot);
        }
    }
    for (selector, v1_slots) in &v1_by_selector {
        let Some(v2_slots) = v2_by_selector.get(selector) else {
            continue;
        };
        let v1_only: Vec<&SlotSummary> = v1_slots
            .iter()
            .filter(|(key, _)| !v2_slots.contains_key(*key))
            .map(|(_, slot)| *slot)
            .collect();
        let v2_only: Vec<&SlotSummary> = v2_slots
            .iter()
            .filter(|(key, _)| !v1_slots.contains_key(*key))
            .map(|(_, slot)| *slot)
            .collect();
        if v1_only.is_empty() || v2_only.is_empty() {
            continue;
        }
        let mut used_v2 = BTreeSet::new();
        for old_slot in &v1_only {
            if let Some(new_slot) = v2_only.iter().find(|candidate| {
                candidate.kind == old_slot.kind && !used_v2.contains(candidate.slot.as_str())
            }) {
                used_v2.insert(new_slot.slot.as_str());
                findings.push(make_finding(
                    Severity::Warning,
                    "shifted_slot_access",
                    &old_slot.slot,
                    format!(
                        "selector {} accesses slot {} in v1 but slot {} in v2",
                        selector, old_slot.slot, new_slot.slot
                    ),
                    ("v1", Some(old_slot)),
                    Some(("v2", Some(new_slot))),
                ));
            }
        }
    }

    DiagnosticReport::new(
        "upgrade_v1_v2_storage_layout_diff",
        vec!["v1".to_string(), "v2".to_string()],
        findings,
    )
}

fn analyze_diamond_collision(facet_bytecodes: &[Vec<u8>]) -> DiagnosticReport {
    let layouts: Vec<RecoveredLayout> = facet_bytecodes
        .iter()
        .map(|bytecode| recover_storage_layout(bytecode))
        .collect();
    let contracts: Vec<String> = (0..facet_bytecodes.len())
        .map(|idx| format!("facet_{idx}"))
        .collect();
    let mut findings = Vec::new();
    for i in 0..layouts.len() {
        for j in (i + 1)..layouts.len() {
            let right_map = layout_map(&layouts[j]);
            let left_label = format!("facet_{i}");
            let right_label = format!("facet_{j}");
            for left_slot in &layouts[i].slots {
                let Some(right_slot) = right_map.get(left_slot.slot.as_str()).copied() else {
                    continue;
                };
                let writes = is_write(&left_slot.access) || is_write(&right_slot.access);
                let (severity, code) = if writes {
                    (Severity::Critical, "facet_slot_collision")
                } else {
                    (Severity::Warning, "facet_slot_collision_readonly")
                };
                findings.push(make_finding(
                    severity,
                    code,
                    &left_slot.slot,
                    format!(
                        "{} facet {}-{} collision: {} ({}) vs {} ({})",
                        if writes { "write" } else { "read-only" },
                        i,
                        j,
                        left_slot.kind.as_str(),
                        format_access(&left_slot.access),
                        right_slot.kind.as_str(),
                        format_access(&right_slot.access)
                    ),
                    (&left_label, Some(left_slot)),
                    Some((&right_label, Some(right_slot))),
                ));
            }
        }
    }
    DiagnosticReport::new("diamond_pairwise_facet_collision", contracts, findings)
}

// ---------------------------------------------------------------------------
// Test bytecode construction helpers
// ---------------------------------------------------------------------------

fn join_bytes(parts: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    parts.into_iter().flatten().collect()
}

fn push_word(word: &Word) -> Vec<u8> {
    match word.iter().position(|b| *b != 0) {
        None => vec![0x5f],
        Some(first) => {
            let len = 32 - first;
            let mut out = Vec::with_capacity(1 + len);
            out.push(0x60 + (len as u8 - 1));
            out.extend_from_slice(&word[first..]);
            out
        }
    }
}

fn push_u64(value: u64) -> Vec<u8> {
    push_word(&word_from_u64(value))
}

fn emit_sload(slot: u64) -> Vec<u8> {
    join_bytes([push_u64(slot), vec![0x54]])
}

fn emit_sstore(slot: u64) -> Vec<u8> {
    join_bytes([push_u64(1), push_u64(slot), vec![0x55]])
}

fn emit_word_sload(slot: &Word) -> Vec<u8> {
    join_bytes([push_word(slot), vec![0x54]])
}

fn emit_word_sstore(slot: &Word) -> Vec<u8> {
    join_bytes([push_u64(1), push_word(slot), vec![0x55]])
}

fn emit_mapping_access(base: u64, write: bool) -> Vec<u8> {
    let mut code = join_bytes([
        push_u64(0xaa),
        push_u64(0),
        vec![0x52],
        push_u64(base),
        push_u64(0x20),
        vec![0x52],
        push_u64(0x40),
        push_u64(0),
        vec![0x20],
    ]);
    if write {
        code.extend_from_slice(&join_bytes([push_u64(1), vec![0x90], vec![0x55]]));
    } else {
        code.extend_from_slice(&[0x54, 0x50]);
    }
    code
}

fn emit_dynamic_array_access(base: u64) -> Vec<u8> {
    join_bytes([
        emit_sload(base),
        vec![0x50],
        push_u64(base),
        push_u64(0),
        vec![0x52],
        push_u64(0x20),
        push_u64(0),
        vec![0x20, 0x54, 0x50],
    ])
}

fn emit_packed_sstore(mask: u64, shift: u8, slot: u64) -> Vec<u8> {
    join_bytes([
        push_u64(0x05),
        push_u64(mask),
        vec![0x16],
        push_u64(u64::from(shift)),
        vec![0x1b],
        push_u64(slot),
        vec![0x55],
    ])
}

fn emit_packed_sload(mask: u64, shift: u8, slot: u64) -> Vec<u8> {
    join_bytes([
        push_u64(slot),
        vec![0x54],
        push_u64(mask),
        vec![0x16],
        push_u64(u64::from(shift)),
        vec![0x1c],
        vec![0x50],
    ])
}

fn standard_erc20_impl_code() -> Vec<u8> {
    join_bytes([
        emit_sstore(0),
        emit_sload(0),
        vec![0x50],
        emit_mapping_access(1, true),
        emit_mapping_access(2, false),
        emit_sstore(3),
        vec![0x00],
    ])
}

fn legacy_proxy_code() -> Vec<u8> {
    join_bytes([
        emit_sstore(0),
        emit_sstore(1),
        emit_sload(0),
        vec![0x50, 0xf4, 0x00],
    ])
}

fn eip1967_proxy_code() -> Vec<u8> {
    let impl_slot = word_from_hex(EIP1967_IMPL_SLOT_HEX);
    let admin_slot = word_from_hex(EIP1967_ADMIN_SLOT_HEX);
    join_bytes([
        emit_word_sload(&impl_slot),
        vec![0x50],
        emit_word_sload(&admin_slot),
        vec![0x50, 0xf4, 0x00],
    ])
}

fn selector_code(selector: [u8; 4], body: &[u8]) -> Vec<u8> {
    let body_pc: u8 = 25;
    let revert_pc = body_pc as usize + body.len();
    assert!(revert_pc <= 0xff, "test selector body too large");
    let mut code = vec![
        0x36,
        0x60,
        0x04,
        0x10,
        0x60,
        revert_pc as u8,
        0x57,
        0x5f,
        0x35,
        0x60,
        0xe0,
        0x1c,
        0x80,
        0x63,
        selector[0],
        selector[1],
        selector[2],
        selector[3],
        0x14,
        0x60,
        body_pc,
        0x57,
        0x60,
        revert_pc as u8,
        0x56,
        0x5b,
    ];
    code.extend_from_slice(body);
    if code.last().copied() != Some(0x00) {
        code.push(0x00);
    }
    code.extend_from_slice(&[0x5b, 0x5f, 0x5f, 0xfd]);
    code
}

fn keccak256(bytes: &[u8]) -> Word {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

fn erc7201_slot(namespace: &str) -> Word {
    let inner = keccak256(namespace.as_bytes());
    // abi.encode(uint256(keccak256(namespace)) - 1)
    let inner_minus_one = word_sub(&inner, &word_from_u64(1));
    let mut slot = keccak256(&inner_minus_one);
    slot[31] = 0;
    slot
}

fn slot_key(value: u64) -> String {
    word_to_hex(&word_from_u64(value))
}

fn find_slot<'a>(layout: &'a RecoveredLayout, key: &str) -> &'a SlotSummary {
    layout
        .slots
        .iter()
        .find(|slot| slot.slot == key)
        .unwrap_or_else(|| panic!("slot {key} not recovered"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn legacy_proxy_collides_with_implementation_slots_zero_and_one() {
    let report = analyze_proxy_collision(&legacy_proxy_code(), &standard_erc20_impl_code());
    assert_eq!(report.verdict, Verdict::Critical);
    let slot0 = slot_key(0);
    let slot1 = slot_key(1);
    let critical: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical && f.code == "proxy_slot_collision")
        .collect();
    assert!(critical.iter().any(|f| f.slot == slot0));
    assert!(critical.iter().any(|f| f.slot == slot1));
    for finding in critical {
        assert!(!finding.left_pcs.is_empty());
        assert!(!finding.right_pcs.is_empty());
    }
}

#[test]
fn safe_eip1967_proxy_is_clean_against_standard_implementation() {
    let proxy = recover_storage_layout(&eip1967_proxy_code());
    assert_eq!(proxy.proxy_kind, ProxyKind::Eip1967TransparentOrUups);
    assert_eq!(proxy.slots.len(), 2);
    for slot in &proxy.slots {
        assert_eq!(slot.kind, SlotKind::Reserved);
        assert_eq!(slot.access, StorageAccessKind::Read);
    }
    let report = analyze_proxy_collision(&eip1967_proxy_code(), &standard_erc20_impl_code());
    assert_eq!(report.verdict, Verdict::Safe);
    assert!(report.findings.is_empty());
    assert!(report.summary.contains("verdict: Safe"));
}

#[test]
fn implementation_reserved_slot_write_is_critical() {
    let impl_slot = word_from_hex(EIP1967_IMPL_SLOT_HEX);
    let admin_slot = word_from_hex(EIP1967_ADMIN_SLOT_HEX);
    let mut broken = standard_erc20_impl_code();
    broken.extend_from_slice(&emit_word_sstore(&impl_slot));
    broken.extend_from_slice(&emit_word_sstore(&admin_slot));
    let report = analyze_proxy_collision(&eip1967_proxy_code(), &broken);
    assert_eq!(report.verdict, Verdict::Critical);
    let reserved: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.code == "reserved_slot_write")
        .collect();
    assert_eq!(reserved.len(), 2);
    assert!(reserved.iter().any(|f| f.slot == word_to_hex(&impl_slot)));
    assert!(reserved.iter().any(|f| f.slot == word_to_hex(&admin_slot)));
    assert!(
        reserved
            .iter()
            .all(|f| f.severity == Severity::Critical && !f.right_pcs.is_empty())
    );
}

#[test]
fn reserved_proxy_slots_are_classified_for_eip1822_beacon_and_legacy_oz() {
    let eip1822 = word_from_hex(EIP1822_PROXIABLE_SLOT_HEX);
    let beacon = word_from_hex(EIP1967_BEACON_SLOT_HEX);
    let zos_impl = word_from_hex(ZEPPELINOS_IMPL_SLOT_HEX);
    let zos_admin = word_from_hex(ZEPPELINOS_ADMIN_SLOT_HEX);

    let eip1822_code = join_bytes([emit_word_sload(&eip1822), vec![0x50, 0xf4, 0x00]]);
    let eip1822_layout = recover_storage_layout(&eip1822_code);
    assert_eq!(eip1822_layout.proxy_kind, ProxyKind::Eip1822Uups);
    assert_eq!(
        find_slot(&eip1822_layout, &word_to_hex(&eip1822)).kind,
        SlotKind::Reserved
    );

    let beacon_code = join_bytes([emit_word_sload(&beacon), vec![0x50, 0xf4, 0x00]]);
    let beacon_layout = recover_storage_layout(&beacon_code);
    assert_eq!(beacon_layout.proxy_kind, ProxyKind::Eip1967BeaconProxy);
    assert_eq!(
        find_slot(&beacon_layout, &word_to_hex(&beacon)).kind,
        SlotKind::Reserved
    );

    let legacy_code = join_bytes([
        emit_word_sload(&zos_impl),
        vec![0x50],
        emit_word_sload(&zos_admin),
        vec![0x50, 0xf4, 0x00],
    ]);
    let legacy_layout = recover_storage_layout(&legacy_code);
    assert_eq!(legacy_layout.proxy_kind, ProxyKind::ZeppelinOsLegacyProxy);
    for word in [&zos_impl, &zos_admin] {
        let slot = find_slot(&legacy_layout, &word_to_hex(word));
        assert_eq!(slot.kind, SlotKind::Reserved);
        assert!(slot.reserved_name.is_some());
    }
}

#[test]
fn mapping_and_dynamic_array_base_slots_are_recovered() {
    let code = join_bytes([
        emit_mapping_access(1, true),
        emit_dynamic_array_access(4),
        vec![0x00],
    ]);
    let layout = recover_storage_layout(&code);
    let mapping = find_slot(&layout, &slot_key(1));
    assert_eq!(mapping.kind, SlotKind::Mapping);
    assert_eq!(mapping.access, StorageAccessKind::Write);
    let dynamic = find_slot(&layout, &slot_key(4));
    assert_eq!(dynamic.kind, SlotKind::DynamicArray);
    assert_eq!(dynamic.access, StorageAccessKind::Read);
}

#[test]
fn packed_bit_mask_and_shift_hints_are_recovered() {
    let code = join_bytes([
        emit_packed_sload(0xff, 8, 5),
        emit_packed_sstore(0x0f, 0, 6),
        vec![0x00],
    ]);
    let layout = recover_storage_layout(&code);
    let read_slot = find_slot(&layout, &slot_key(5));
    assert_eq!(read_slot.kind, SlotKind::Packed);
    assert_eq!(read_slot.bit_masks, vec![word_to_hex(&word_from_u64(0xff))]);
    assert_eq!(read_slot.shifts, vec![8]);
    let write_slot = find_slot(&layout, &slot_key(6));
    assert_eq!(write_slot.kind, SlotKind::Packed);
    assert_eq!(
        write_slot.bit_masks,
        vec![word_to_hex(&word_from_u64(0x0f))]
    );
    assert_eq!(write_slot.shifts, vec![0]);
    assert_eq!(write_slot.access, StorageAccessKind::Write);
}

#[test]
fn safe_append_only_upgrade_is_clean() {
    let v1 = join_bytes([emit_sstore(0), emit_mapping_access(1, true), vec![0x00]]);
    let v2 = join_bytes([
        emit_sstore(0),
        emit_mapping_access(1, true),
        emit_sstore(2),
        vec![0x00],
    ]);
    let report = analyze_upgrade(&v1, &v2);
    assert_eq!(report.verdict, Verdict::Safe);
    assert!(report.findings.iter().all(|f| f.severity == Severity::Info));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "appended_slot" && f.slot == slot_key(2))
    );
}

#[test]
fn upgrade_scalar_to_mapping_is_a_critical_kind_mismatch() {
    let v1 = join_bytes([emit_sstore(0), vec![0x00]]);
    let v2 = join_bytes([emit_mapping_access(0, true), vec![0x00]]);
    let report = analyze_upgrade(&v1, &v2);
    assert_eq!(report.verdict, Verdict::Critical);
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "kind_mismatch" && f.slot == slot_key(0))
        .expect("kind mismatch finding");
    assert_eq!(finding.severity, Severity::Critical);
    assert!(finding.message.contains("scalar"));
    assert!(finding.message.contains("mapping"));
}

#[test]
fn upgrade_packed_mask_mismatch_is_critical() {
    let v1 = join_bytes([emit_packed_sstore(0x0f, 0, 0), vec![0x00]]);
    let v2 = join_bytes([emit_packed_sstore(0xff, 8, 0), vec![0x00]]);
    let report = analyze_upgrade(&v1, &v2);
    assert_eq!(report.verdict, Verdict::Critical);
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "packed_mask_mismatch" && f.slot == slot_key(0))
        .expect("packed mask mismatch finding");
    assert_eq!(finding.severity, Severity::Critical);
    assert!(!finding.left_pcs.is_empty());
    assert!(!finding.right_pcs.is_empty());
}

#[test]
fn upgrade_inserted_variable_shifting_mapping_base_is_flagged() {
    let v1 = join_bytes([emit_mapping_access(0, true), emit_sstore(1), vec![0x00]]);
    let v2 = join_bytes([emit_sstore(0), emit_mapping_access(1, true), vec![0x00]]);
    let report = analyze_upgrade(&v1, &v2);
    assert_eq!(report.verdict, Verdict::Critical);
    let shifted = report
        .findings
        .iter()
        .find(|f| f.code == "shifted_base_slot")
        .expect("shifted mapping base finding");
    assert_eq!(shifted.severity, Severity::Warning);
    assert_eq!(shifted.slot, slot_key(0));
    assert!(shifted.message.contains(&slot_key(1)));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "kind_mismatch" && f.slot == slot_key(0))
    );
}

#[test]
fn upgrade_selector_slot_access_shift_is_flagged() {
    let selector = [0x12, 0x34, 0x56, 0x78];
    let v1 = selector_code(selector, &emit_sstore(0));
    let v2 = selector_code(selector, &emit_sstore(1));
    let report = analyze_upgrade(&v1, &v2);
    let shifted = report
        .findings
        .iter()
        .find(|f| f.code == "shifted_slot_access")
        .expect("selector shift finding");
    assert_eq!(shifted.severity, Severity::Warning);
    assert_eq!(shifted.slot, slot_key(0));
    assert_eq!(shifted.left_selectors, vec!["0x12345678".to_string()]);
    assert_eq!(shifted.right_selectors, vec!["0x12345678".to_string()]);
    assert!(shifted.message.contains(&slot_key(1)));
}

#[test]
fn erc7201_matching_namespace_is_safe_and_shifted_namespace_is_flagged() {
    let ns_a = erc7201_slot("example.storage.Main");
    let ns_b = erc7201_slot("example.storage.Other");
    assert_eq!(ns_a[31], 0);
    assert_ne!(ns_a, ns_b);

    let v1 = join_bytes([emit_word_sstore(&ns_a), vec![0x00]]);
    let matching_v2 = join_bytes([emit_word_sstore(&ns_a), vec![0x00]]);
    let same_report = analyze_upgrade(&v1, &matching_v2);
    assert_eq!(same_report.verdict, Verdict::Safe);
    assert!(same_report.findings.is_empty());
    let layout = recover_storage_layout(&v1);
    assert_eq!(
        find_slot(&layout, &word_to_hex(&ns_a)).kind,
        SlotKind::Namespaced
    );

    let shifted_v2 = join_bytes([emit_word_sstore(&ns_b), vec![0x00]]);
    let shifted_report = analyze_upgrade(&v1, &shifted_v2);
    assert_eq!(shifted_report.verdict, Verdict::Warning);
    let shifted = shifted_report
        .findings
        .iter()
        .find(|f| f.code == "shifted_namespace")
        .expect("shifted namespace finding");
    assert_eq!(shifted.severity, Severity::Warning);
    assert_eq!(shifted.slot, word_to_hex(&ns_a));
    assert!(shifted.message.contains(&word_to_hex(&ns_b)));
    assert!(
        shifted_report
            .findings
            .iter()
            .any(|f| f.code == "new_namespace" && f.slot == word_to_hex(&ns_b))
    );
}

#[test]
fn diamond_facets_are_checked_pairwise_for_slot_collisions() {
    let facet_a = join_bytes([emit_sstore(0), emit_sstore(1), vec![0x00]]);
    let facet_b = join_bytes([emit_sstore(1), emit_sstore(2), vec![0x00]]);
    let facet_c = join_bytes([emit_sstore(2), emit_sstore(0), vec![0x00]]);
    let report = analyze_diamond_collision(&[facet_a, facet_b, facet_c]);
    assert_eq!(report.verdict, Verdict::Critical);
    assert_eq!(report.contracts.len(), 3);
    assert_eq!(report.findings.len(), 3);
    for slot in [slot_key(0), slot_key(1), slot_key(2)] {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.slot == slot && f.code == "facet_slot_collision")
        );
    }
    for finding in &report.findings {
        assert_eq!(finding.severity, Severity::Critical);
        assert!(finding.left_contract.is_some());
        assert!(finding.right_contract.is_some());
        assert_ne!(finding.left_contract, finding.right_contract);
    }
}

#[test]
fn empty_and_stateless_contracts_are_safe() {
    let empty = recover_storage_layout(&[]);
    assert!(empty.slots.is_empty());
    assert_eq!(empty.proxy_kind, ProxyKind::None);

    let stop_only = [0x00u8];
    let stop_layout = recover_storage_layout(&stop_only);
    assert!(stop_layout.slots.is_empty());

    let proxy_report = analyze_proxy_collision(&[], &stop_only);
    assert_eq!(proxy_report.verdict, Verdict::Safe);
    assert!(proxy_report.findings.is_empty());

    let upgrade_report = analyze_upgrade(&[], &stop_only);
    assert_eq!(upgrade_report.verdict, Verdict::Safe);
    assert!(upgrade_report.findings.is_empty());

    let diamond_report = analyze_diamond_collision(&[]);
    assert_eq!(diamond_report.verdict, Verdict::Safe);
    assert!(diamond_report.findings.is_empty());
}

#[test]
fn adversarial_truncated_and_high_slot_bytecodes_do_not_panic() {
    let mut high = [0u8; 32];
    high[0] = 0x12;
    high[31] = 0x02;
    let high_code = join_bytes([push_word(&high), vec![0x54, 0x00]]);
    let high_layout = recover_storage_layout(&high_code);
    let high_slot = find_slot(&high_layout, &word_to_hex(&high));
    assert_eq!(high_slot.kind, SlotKind::Scalar);

    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xfe],
        vec![0x7f],
        vec![0x62, 0x01],
        vec![0x5f, 0x54, 0x55, 0x20, 0x5b, 0x56],
        vec![0x7f; 64],
        vec![0x33, 0x5f, 0x52, 0x60, 0x40, 0x5f, 0x20, 0x54, 0x50],
        vec![0x5b, 0x5b, 0x5b, 0x5f, 0x5f, 0x55],
    ];
    for case in &cases {
        let layout = recover_storage_layout(case);
        let _ = analyze_proxy_collision(case, &high_code);
        let _ = analyze_upgrade(case, &high_code);
        let _ = analyze_diamond_collision(&[case.clone(), high_code.clone()]);
        let _ = layout.slots.len();
    }

    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for len in 0..40usize {
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            bytes.push((state >> 32) as u8);
        }
        let layout = recover_storage_layout(&bytes);
        let _ = analyze_upgrade(&bytes, &high_code);
        let _ = analyze_proxy_collision(&high_code, &bytes);
        let _ = layout.slots.len();
    }
}

#[test]
fn reports_are_deterministic_sorted_and_json_serializable() {
    let proxy_code = legacy_proxy_code();
    let impl_code = standard_erc20_impl_code();
    let report_a = analyze_proxy_collision(&proxy_code, &impl_code);
    let report_b = analyze_proxy_collision(&proxy_code, &impl_code);
    assert_eq!(report_a, report_b);

    let json_a = report_a.to_json_pretty().expect("serialize report");
    let json_b = report_b.to_json_pretty().expect("serialize report");
    assert_eq!(json_a, json_b);
    let round_trip: DiagnosticReport = serde_json::from_str(&json_a).expect("deserialize report");
    assert_eq!(round_trip, report_a);

    let ordered = report_a.findings.windows(2).all(|pair| {
        (pair[0].severity, pair[0].slot.as_str()) <= (pair[1].severity, pair[1].slot.as_str())
    });
    assert!(ordered, "findings must be sorted by severity then slot");
    assert!(report_a.summary.contains("Critical"));
    assert!(report_a.summary.contains("proxy_slot_collision"));
    assert!(json_a.contains("\"findings\""));
    assert!(json_a.contains("\"verdict\": \"critical\""));

    let upgrade_report = analyze_upgrade(
        &join_bytes([emit_mapping_access(0, true), emit_sstore(1), vec![0x00]]),
        &join_bytes([emit_sstore(0), emit_mapping_access(1, true), vec![0x00]]),
    );
    let upgrade_a = upgrade_report.to_json_pretty().expect("serialize upgrade");
    let upgrade_b = analyze_upgrade(
        &join_bytes([emit_mapping_access(0, true), emit_sstore(1), vec![0x00]]),
        &join_bytes([emit_sstore(0), emit_mapping_access(1, true), vec![0x00]]),
    )
    .to_json_pretty()
    .expect("serialize upgrade");
    assert_eq!(upgrade_a, upgrade_b);
    let upgrade_ordered = upgrade_report.findings.windows(2).all(|pair| {
        (pair[0].severity, pair[0].slot.as_str()) <= (pair[1].severity, pair[1].slot.as_str())
    });
    assert!(upgrade_ordered);
}

#[test]
fn reserved_slot_proxy_write_overlap_with_implementation_is_readonly_warning() {
    let impl_slot = word_from_hex(EIP1967_IMPL_SLOT_HEX);
    // Proxy reads the EIP-1967 slot; implementation also reads it but never writes it.
    let proxy = join_bytes([emit_word_sload(&impl_slot), vec![0x50, 0xf4, 0x00]]);
    let implementation = join_bytes([emit_word_sload(&impl_slot), vec![0x50, 0x00]]);
    let report = analyze_proxy_collision(&proxy, &implementation);
    assert_eq!(report.verdict, Verdict::Warning);
    let finding = report
        .findings
        .iter()
        .find(|f| f.slot == word_to_hex(&impl_slot))
        .expect("readonly overlap finding");
    assert_eq!(finding.severity, Severity::Warning);
    assert_eq!(finding.code, "proxy_slot_collision_readonly");
}
