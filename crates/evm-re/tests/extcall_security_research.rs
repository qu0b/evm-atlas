//! Stage-3 research prototype: external-call provenance, outbound selectors,
//! and Checks-Effects-Interactions (CEI) / reentrancy heuristics.
//!
//! This file is intentionally self-contained as an integration test target. It
//! builds only on top of `evm_re::{disassemble, ControlFlowGraph}` and is meant
//! to be promoted into a regular analysis pass once the shape stabilizes.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_REACHABLE_BLOCKS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExternalCallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
    Create,
    Create2,
    SelfDestruct,
}

impl ExternalCallKind {
    fn from_opcode(byte: u8) -> Option<Self> {
        match byte {
            0xf0 => Some(Self::Create),
            0xf1 => Some(Self::Call),
            0xf2 => Some(Self::CallCode),
            0xf4 => Some(Self::DelegateCall),
            0xf5 => Some(Self::Create2),
            0xfa => Some(Self::StaticCall),
            0xff => Some(Self::SelfDestruct),
            _ => None,
        }
    }

    fn is_state_capable(self) -> bool {
        !matches!(self, Self::StaticCall)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallTarget {
    ConstAddress([u8; 20]),
    StorageSlot(u64),
    CallDataArg(usize),
    Caller,
    Dynamic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueTransfer {
    Zero,
    NonZero,
    CallValue,
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCallSite {
    pub pc: usize,
    pub block_pc: usize,
    pub kind: ExternalCallKind,
    pub target: CallTarget,
    pub value: Option<ValueTransfer>,
    pub selector: Option<[u8; 4]>,
    pub return_checked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityReport {
    pub sites: Vec<ExternalCallSite>,
    pub has_post_call_sstore: bool,
    pub has_reentrancy_guard: bool,
}

/// Analyze reachable code from `entry_pc` for external calls, target
/// provenance, outbound 4-byte selectors, return-value checks, and CEI /
/// reentrancy-guard heuristics.
pub fn analyze_external_calls(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> SecurityReport {
    let reachable = cfg.reachable_from(entry_pc, MAX_REACHABLE_BLOCKS);
    if !reachable.contains(&entry_pc) {
        return SecurityReport {
            sites: Vec::new(),
            has_post_call_sstore: false,
            has_reentrancy_guard: false,
        };
    }

    let mut sites: BTreeMap<usize, ExternalCallSite> = BTreeMap::new();
    let mut sstores: Vec<StorageWrite> = Vec::new();
    let mut sloads: Vec<(usize, Option<u64>)> = Vec::new();
    let mut tstores: Vec<TransientWrite> = Vec::new();
    let mut tloads: Vec<(usize, Option<u64>)> = Vec::new();
    let mut reverts: Vec<usize> = Vec::new();

    let mut pending: BTreeMap<usize, BlockState> = BTreeMap::new();
    pending.insert(entry_pc, BlockState::default());
    let mut queue: VecDeque<usize> = VecDeque::new();
    queue.push_back(entry_pc);
    let mut processed: BTreeSet<usize> = BTreeSet::new();

    while let Some(block_pc) = queue.pop_front() {
        if !processed.insert(block_pc) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(mut state) = pending.remove(&block_pc) else {
            continue;
        };

        simulate_block(
            insns,
            block.insn_start,
            block.insn_end,
            block_pc,
            &mut state,
            &mut sites,
            &mut sstores,
            &mut sloads,
            &mut tstores,
            &mut tloads,
            &mut reverts,
        );

        for edge in &block.edges {
            if !reachable.contains(&edge.target_pc) {
                continue;
            }
            match pending.entry(edge.target_pc) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(state.clone());
                    queue.push_back(edge.target_pc);
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    merge_state(slot.get_mut(), &state);
                    if !processed.contains(&edge.target_pc) {
                        queue.push_back(edge.target_pc);
                    }
                }
            }
        }
    }

    let mut site_vec: Vec<ExternalCallSite> = sites.into_values().collect();
    site_vec.sort_by_key(|site| site.pc);

    sstores.sort_by_key(|write| write.pc);
    sloads.sort_by_key(|(pc, _)| *pc);
    tstores.sort_by_key(|write| write.pc);
    tloads.sort_by_key(|(pc, _)| *pc);
    reverts.sort_unstable();

    let has_post_call_sstore = site_vec.iter().any(|site| {
        site.kind.is_state_capable()
            && has_sstore_reachable_after(site.pc, site.block_pc, insns, cfg, &reachable)
    });

    let has_reentrancy_guard = has_transient_reentrancy_lock(&site_vec, &tloads, &tstores)
        || has_sstore_reentrancy_lock(&site_vec, &sloads, &sstores, &reverts);

    SecurityReport {
        sites: site_vec,
        has_post_call_sstore,
        has_reentrancy_guard,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StorageWrite {
    pc: usize,
    slot: Option<u64>,
    value: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransientWrite {
    pc: usize,
    slot: Option<u64>,
    value: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Const([u8; 32]),
    Caller,
    CallValue,
    CalldataArg(usize),
    StorageSlot(u64),
    CallSuccess(usize),
    CheckedSuccess(usize),
    Unknown,
}

impl Val {
    fn const_u64(value: u64) -> Self {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        Self::Const(word)
    }

    fn as_const_word(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Const(word) => Some(word),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        let word = self.as_const_word()?;
        if word[..24].iter().any(|&byte| byte != 0) {
            return None;
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&word[24..]);
        Some(u64::from_be_bytes(buf))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct BlockState {
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
}

fn merge_state(dst: &mut BlockState, src: &BlockState) {
    if dst.stack.len() != src.stack.len() {
        dst.stack.clear();
    } else {
        for (left, right) in dst.stack.iter_mut().zip(src.stack.iter()) {
            if left != right {
                *left = Val::Unknown;
            }
        }
    }
    dst.mem
        .retain(|offset, value| src.mem.get(offset) == Some(value));
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

#[allow(clippy::too_many_arguments)]
fn simulate_block(
    insns: &[Instruction],
    insn_start: usize,
    insn_end: usize,
    block_pc: usize,
    state: &mut BlockState,
    sites: &mut BTreeMap<usize, ExternalCallSite>,
    sstores: &mut Vec<StorageWrite>,
    sloads: &mut Vec<(usize, Option<u64>)>,
    tstores: &mut Vec<TransientWrite>,
    tloads: &mut Vec<(usize, Option<u64>)>,
    reverts: &mut Vec<usize>,
) {
    for insn in &insns[insn_start..insn_end] {
        let byte = insn.opcode.byte;
        if let Some(kind) = ExternalCallKind::from_opcode(byte) {
            simulate_external_call(insn.pc, block_pc, kind, state, sites);
            continue;
        }

        match byte {
            // PUSH0..PUSH32
            0x5f..=0x7f => {
                let val = insn.imm_as_word32().map(Val::Const).unwrap_or(Val::Unknown);
                state.stack.push(val);
            }
            // DUP1..DUP16
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize + 1;
                if state.stack.len() >= depth {
                    let val = state.stack[state.stack.len() - depth].clone();
                    state.stack.push(val);
                } else {
                    state.stack.push(Val::Unknown);
                }
            }
            // SWAP1..SWAP16
            0x90..=0x9f => {
                let depth = (byte - 0x90) as usize + 1;
                let len = state.stack.len();
                if len > depth {
                    state.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = pop_val(&mut state.stack);
            }
            0x01 => {
                let a = pop_val(&mut state.stack);
                let b = pop_val(&mut state.stack);
                let folded = match (a.as_u64(), b.as_u64()) {
                    (Some(x), Some(y)) => Val::const_u64(x.wrapping_add(y)),
                    _ => Val::Unknown,
                };
                state.stack.push(folded);
            }
            0x03 => {
                let a = pop_val(&mut state.stack);
                let b = pop_val(&mut state.stack);
                let folded = match (a.as_u64(), b.as_u64()) {
                    (Some(x), Some(y)) => Val::const_u64(x.wrapping_sub(y)),
                    _ => Val::Unknown,
                };
                state.stack.push(folded);
            }
            0x16 => {
                let a = pop_val(&mut state.stack);
                let b = pop_val(&mut state.stack);
                state.stack.push(and_values(a, b));
            }
            0x1b => {
                let shift = pop_val(&mut state.stack);
                let value = pop_val(&mut state.stack);
                let folded = match (shift.as_u64(), value.as_const_word()) {
                    (Some(bits), Some(word)) if bits < 256 => {
                        Val::Const(shl_word(word, bits as u32))
                    }
                    _ => Val::Unknown,
                };
                state.stack.push(folded);
            }
            0x15 => {
                let arg = pop_val(&mut state.stack);
                let result = match arg {
                    Val::CallSuccess(pc) => Val::CheckedSuccess(pc),
                    Val::Const(word) => {
                        Val::const_u64(u64::from(word.iter().all(|&byte| byte == 0)))
                    }
                    _ => Val::Unknown,
                };
                state.stack.push(result);
            }
            0x33 => state.stack.push(Val::Caller),
            0x34 => state.stack.push(Val::CallValue),
            0x35 => {
                let offset = pop_val(&mut state.stack);
                let result = match offset.as_u64() {
                    Some(byte_offset) => Val::CalldataArg((byte_offset / 32) as usize),
                    None => Val::Unknown,
                };
                state.stack.push(result);
            }
            0x52 => {
                let offset = pop_val(&mut state.stack);
                let value = pop_val(&mut state.stack);
                if let Some(off) = offset.as_u64() {
                    let end = off.saturating_add(32);
                    state
                        .mem
                        .retain(|&stored, _| !(stored >= off && stored < end));
                    state.mem.insert(off, value);
                }
            }
            0x53 => {
                let offset = pop_val(&mut state.stack);
                let _value = pop_val(&mut state.stack);
                if let Some(off) = offset.as_u64() {
                    state
                        .mem
                        .retain(|&stored, _| !(stored <= off && off < stored.saturating_add(32)));
                } else {
                    state.mem.clear();
                }
            }
            0x51 => {
                let offset = pop_val(&mut state.stack);
                let loaded = offset
                    .as_u64()
                    .and_then(|off| state.mem.get(&off).cloned())
                    .unwrap_or(Val::Unknown);
                state.stack.push(loaded);
            }
            0x37 | 0x39 | 0x3e | 0x5e => {
                let _ = pop_val(&mut state.stack);
                let _ = pop_val(&mut state.stack);
                let _ = pop_val(&mut state.stack);
                state.mem.clear();
            }
            0x54 => {
                let slot_val = pop_val(&mut state.stack);
                let slot = slot_val.as_u64();
                sloads.push((insn.pc, slot));
                let result = slot.map(Val::StorageSlot).unwrap_or(Val::Unknown);
                state.stack.push(result);
            }
            0x55 => {
                let slot_val = pop_val(&mut state.stack);
                let value_val = pop_val(&mut state.stack);
                sstores.push(StorageWrite {
                    pc: insn.pc,
                    slot: slot_val.as_u64(),
                    value: value_val.as_u64(),
                });
            }
            0x5c => {
                let slot_val = pop_val(&mut state.stack);
                tloads.push((insn.pc, slot_val.as_u64()));
                state.stack.push(Val::Unknown);
            }
            0x5d => {
                let slot_val = pop_val(&mut state.stack);
                let value_val = pop_val(&mut state.stack);
                tstores.push(TransientWrite {
                    pc: insn.pc,
                    slot: slot_val.as_u64(),
                    value: value_val.as_u64(),
                });
            }
            0x57 => {
                let _dest = pop_val(&mut state.stack);
                let cond = pop_val(&mut state.stack);
                mark_success_checked(&cond, sites);
            }
            0x56 => {
                let _dest = pop_val(&mut state.stack);
            }
            0xfd => {
                let _offset = pop_val(&mut state.stack);
                let _size = pop_val(&mut state.stack);
                reverts.push(insn.pc);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_val(&mut state.stack);
                }
                for _ in 0..insn.opcode.outputs {
                    state.stack.push(Val::Unknown);
                }
            }
        }
    }
}

fn simulate_external_call(
    pc: usize,
    block_pc: usize,
    kind: ExternalCallKind,
    state: &mut BlockState,
    sites: &mut BTreeMap<usize, ExternalCallSite>,
) {
    let (target, value, selector) = match kind {
        ExternalCallKind::Call | ExternalCallKind::CallCode => {
            let _gas = pop_val(&mut state.stack);
            let target_val = pop_val(&mut state.stack);
            let value_val = pop_val(&mut state.stack);
            let args_offset = pop_val(&mut state.stack);
            let args_size = pop_val(&mut state.stack);
            let _ret_offset = pop_val(&mut state.stack);
            let _ret_size = pop_val(&mut state.stack);
            (
                classify_target(&target_val),
                Some(classify_value(&value_val)),
                selector_from_memory(&state.mem, &args_offset, &args_size),
            )
        }
        ExternalCallKind::DelegateCall | ExternalCallKind::StaticCall => {
            let _gas = pop_val(&mut state.stack);
            let target_val = pop_val(&mut state.stack);
            let args_offset = pop_val(&mut state.stack);
            let args_size = pop_val(&mut state.stack);
            let _ret_offset = pop_val(&mut state.stack);
            let _ret_size = pop_val(&mut state.stack);
            (
                classify_target(&target_val),
                None,
                selector_from_memory(&state.mem, &args_offset, &args_size),
            )
        }
        ExternalCallKind::Create => {
            let _value = pop_val(&mut state.stack);
            let _offset = pop_val(&mut state.stack);
            let _size = pop_val(&mut state.stack);
            (CallTarget::Dynamic, None, None)
        }
        ExternalCallKind::Create2 => {
            let _value = pop_val(&mut state.stack);
            let _offset = pop_val(&mut state.stack);
            let _size = pop_val(&mut state.stack);
            let _salt = pop_val(&mut state.stack);
            (CallTarget::Dynamic, None, None)
        }
        ExternalCallKind::SelfDestruct => {
            let beneficiary = pop_val(&mut state.stack);
            (classify_target(&beneficiary), None, None)
        }
    };

    let return_checked = if matches!(kind, ExternalCallKind::SelfDestruct) {
        None
    } else {
        Some(false)
    };

    sites.insert(
        pc,
        ExternalCallSite {
            pc,
            block_pc,
            kind,
            target,
            value,
            selector,
            return_checked,
        },
    );

    if !matches!(kind, ExternalCallKind::SelfDestruct) {
        state.stack.push(Val::CallSuccess(pc));
    }
}

fn classify_target(val: &Val) -> CallTarget {
    match val {
        Val::Const(word) => address_from_word(word)
            .map(CallTarget::ConstAddress)
            .unwrap_or(CallTarget::Dynamic),
        Val::StorageSlot(slot) => CallTarget::StorageSlot(*slot),
        Val::CalldataArg(index) => CallTarget::CallDataArg(*index),
        Val::Caller => CallTarget::Caller,
        _ => CallTarget::Dynamic,
    }
}

fn classify_value(val: &Val) -> ValueTransfer {
    match val {
        Val::Const(word) => {
            if word.iter().all(|&byte| byte == 0) {
                ValueTransfer::Zero
            } else {
                ValueTransfer::NonZero
            }
        }
        Val::CallValue => ValueTransfer::CallValue,
        _ => ValueTransfer::Dynamic,
    }
}

fn address_from_word(word: &[u8; 32]) -> Option<[u8; 20]> {
    if word[..12].iter().any(|&byte| byte != 0) {
        return None;
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..]);
    Some(addr)
}

fn selector_from_memory(
    mem: &BTreeMap<u64, Val>,
    args_offset: &Val,
    args_size: &Val,
) -> Option<[u8; 4]> {
    let offset = args_offset.as_u64()?;
    let size = args_size.as_u64()?;
    if size < 4 {
        return None;
    }
    let word = mem.get(&offset)?.as_const_word()?;
    if word[..4].iter().all(|&byte| byte == 0) {
        return None;
    }
    if word[4..].iter().any(|&byte| byte != 0) {
        return None;
    }
    Some([word[0], word[1], word[2], word[3]])
}

fn and_values(a: Val, b: Val) -> Val {
    match (&a, &b) {
        (Val::StorageSlot(slot), Val::Const(mask)) | (Val::Const(mask), Val::StorageSlot(slot))
            if is_address_mask(mask) =>
        {
            Val::StorageSlot(*slot)
        }
        (Val::Const(left), Val::Const(right)) => {
            let mut word = [0u8; 32];
            for (idx, byte) in word.iter_mut().enumerate() {
                *byte = left[idx] & right[idx];
            }
            Val::Const(word)
        }
        _ => Val::Unknown,
    }
}

fn is_address_mask(mask: &[u8; 32]) -> bool {
    mask[..12].iter().all(|&byte| byte == 0) && mask[12..].iter().all(|&byte| byte == 0xff)
}

fn shl_word(word: &[u8; 32], shift: u32) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for (dest_idx, slot) in out.iter_mut().enumerate() {
        let src_idx = dest_idx + byte_shift;
        if src_idx >= 32 {
            continue;
        }
        let mut byte = word[src_idx] << bit_shift;
        if bit_shift > 0 && src_idx + 1 < 32 {
            byte |= word[src_idx + 1] >> (8 - bit_shift);
        }
        *slot = byte;
    }
    out
}

fn mark_success_checked(cond: &Val, sites: &mut BTreeMap<usize, ExternalCallSite>) {
    let site_pc = match cond {
        Val::CallSuccess(pc) | Val::CheckedSuccess(pc) => *pc,
        _ => return,
    };
    if let Some(site) = sites.get_mut(&site_pc) {
        site.return_checked = Some(true);
    }
}

fn has_sstore_reachable_after(
    call_pc: usize,
    block_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> bool {
    let Some(block) = cfg.blocks.get(&block_pc) else {
        return false;
    };

    let Some(call_idx) = insns[block.insn_start..block.insn_end]
        .iter()
        .position(|insn| insn.pc == call_pc)
    else {
        return false;
    };
    if insns[block.insn_start + call_idx + 1..block.insn_end]
        .iter()
        .any(|insn| insn.opcode.byte == 0x55)
    {
        return true;
    }

    let mut seen: BTreeSet<usize> = BTreeSet::new();
    seen.insert(block_pc);
    let mut queue: VecDeque<usize> = VecDeque::new();
    for edge in &block.edges {
        if reachable.contains(&edge.target_pc) && seen.insert(edge.target_pc) {
            queue.push_back(edge.target_pc);
        }
    }
    while let Some(current) = queue.pop_front() {
        let Some(current_block) = cfg.blocks.get(&current) else {
            continue;
        };
        if insns[current_block.insn_start..current_block.insn_end]
            .iter()
            .any(|insn| insn.opcode.byte == 0x55)
        {
            return true;
        }
        for edge in &current_block.edges {
            if reachable.contains(&edge.target_pc) && seen.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
    }
    false
}

fn has_transient_reentrancy_lock(
    sites: &[ExternalCallSite],
    tloads: &[(usize, Option<u64>)],
    tstores: &[TransientWrite],
) -> bool {
    for call in sites.iter().filter(|site| site.kind.is_state_capable()) {
        for pre in tstores
            .iter()
            .filter(|write| write.pc < call.pc && matches!(write.value, Some(value) if value != 0))
        {
            let Some(slot) = pre.slot else {
                continue;
            };
            let has_load_before = tloads
                .iter()
                .any(|&(pc, load_slot)| pc < call.pc && load_slot == Some(slot));
            let has_release_after = tstores.iter().any(|write| {
                write.pc > call.pc && write.slot == Some(slot) && write.value == Some(0)
            });
            if has_load_before && has_release_after {
                return true;
            }
        }
    }
    false
}

fn has_sstore_reentrancy_lock(
    sites: &[ExternalCallSite],
    sloads: &[(usize, Option<u64>)],
    sstores: &[StorageWrite],
    reverts: &[usize],
) -> bool {
    for call in sites.iter().filter(|site| site.kind.is_state_capable()) {
        for pre in sstores
            .iter()
            .filter(|write| write.pc < call.pc && write.value == Some(2))
        {
            let Some(slot) = pre.slot else {
                continue;
            };
            let has_sload_before = sloads
                .iter()
                .any(|&(pc, load_slot)| pc < pre.pc && load_slot == Some(slot));
            let has_revert_before_call = reverts.iter().any(|&pc| pc < call.pc);
            let has_reset_after = sstores.iter().any(|write| {
                write.pc > call.pc && write.slot == Some(slot) && write.value == Some(1)
            });
            if has_sload_before && has_revert_before_call && has_reset_after {
                return true;
            }
        }
    }
    false
}

/// Minimal hand-assembly helper used by the test bytecodes.
struct Asm(Vec<u8>);

impl Asm {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn op(&mut self, byte: u8) {
        self.0.push(byte);
    }

    fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            self.0.push(0x5f);
            return;
        }
        assert!(data.len() <= 32, "PUSH immediate must fit in 32 bytes");
        self.0.push(0x5f + data.len() as u8);
        self.0.extend_from_slice(data);
    }

    fn push_u64(&mut self, value: u64) {
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&byte| byte != 0).unwrap_or(7);
        self.push(&bytes[first..]);
    }

    fn pc(&self) -> usize {
        self.0.len()
    }

    fn patch_u16(&mut self, pos: usize, value: u16) {
        self.0[pos..pos + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

fn run_analysis(code: &[u8], entry_pc: usize) -> SecurityReport {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    analyze_external_calls(&insns, &cfg, entry_pc)
}

#[test]
fn vault_calls_erc20_transfer_on_storage_token_with_checked_return() {
    let recipient = [0x11u8; 20];
    let mut asm = Asm::new();

    // Build calldata at memory offset 0x80:
    // selector 0xa9059cbb = transfer(address,uint256)
    asm.push(&[0xa9, 0x05, 0x9c, 0xbb]);
    asm.push(&[0xe0]);
    asm.op(0x1b); // SHL(224, selector)
    asm.push_u64(0x80);
    asm.op(0x52); // MSTORE(0x80, selector_word)

    asm.push(&recipient);
    asm.push_u64(0x84);
    asm.op(0x52); // MSTORE(0x84, recipient)

    asm.push(&[]); // retSize = 0
    asm.push(&[]); // retOffset = 0
    asm.push_u64(0x44); // argsSize = 4 + 32 + 32
    asm.push_u64(0x80); // argsOffset = 0x80
    asm.push(&[]); // value = 0

    // target = address(sload(0))
    asm.push(&[]);
    asm.op(0x54); // SLOAD(0)
    asm.push(&[0xff; 20]);
    asm.op(0x16); // AND address mask

    asm.op(0x5a); // GAS
    let call_pc = asm.pc();
    asm.op(0xf1); // CALL

    // Checked success: ISZERO -> JUMPI to revert block.
    asm.op(0x15); // ISZERO
    asm.push(&[0x00, 0x00]); // PUSH2 placeholder
    let patch_pos = asm.pc() - 2;
    asm.op(0x57); // JUMPI
    asm.op(0x00); // STOP success path
    let revert_dest = asm.pc();
    asm.op(0x5b); // JUMPDEST revert path
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd); // REVERT
    asm.patch_u16(patch_pos, u16::try_from(revert_dest).unwrap());

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 1);
    let site = &report.sites[0];
    assert_eq!(site.pc, call_pc);
    assert_eq!(site.block_pc, 0);
    assert_eq!(site.kind, ExternalCallKind::Call);
    assert_eq!(site.target, CallTarget::StorageSlot(0));
    assert_eq!(site.value, Some(ValueTransfer::Zero));
    assert_eq!(site.selector, Some([0xa9, 0x05, 0x9c, 0xbb]));
    assert_eq!(site.return_checked, Some(true));
    assert!(!report.has_post_call_sstore);
    assert!(!report.has_reentrancy_guard);
}

#[test]
fn vulnerable_withdraw_call_before_sstore_has_no_lock() {
    let mut asm = Asm::new();
    asm.push(&[]); // retSize
    asm.push(&[]); // retOffset
    asm.push(&[]); // argsSize
    asm.push(&[]); // argsOffset
    asm.push_u64(1); // value = 1 wei
    asm.op(0x33); // CALLER
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP success (unchecked)

    // Balance zeroing happens AFTER the interaction (CEI violation).
    asm.push(&[]);
    asm.push_u64(1);
    asm.op(0x55); // SSTORE(slot 1, 0)
    asm.op(0x00);

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 1);
    let site = &report.sites[0];
    assert_eq!(site.kind, ExternalCallKind::Call);
    assert_eq!(site.target, CallTarget::Caller);
    assert_eq!(site.value, Some(ValueTransfer::NonZero));
    assert_eq!(site.return_checked, Some(false));
    assert!(report.has_post_call_sstore);
    assert!(!report.has_reentrancy_guard);
}

#[test]
fn safe_cei_withdraw_sstores_before_call() {
    let mut asm = Asm::new();
    asm.push(&[]);
    asm.push_u64(1);
    asm.op(0x55); // SSTORE(slot 1, 0) before interaction

    asm.push(&[]); // retSize
    asm.push(&[]); // retOffset
    asm.push(&[]); // argsSize
    asm.push(&[]); // argsOffset
    asm.op(0x34); // CALLVALUE
    asm.op(0x33); // CALLER
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP
    asm.op(0x00);

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 1);
    let site = &report.sites[0];
    assert_eq!(site.target, CallTarget::Caller);
    assert_eq!(site.value, Some(ValueTransfer::CallValue));
    assert!(!report.has_post_call_sstore);
    assert!(!report.has_reentrancy_guard);
}

#[test]
fn transient_storage_guarded_withdraw_is_detected() {
    let lock_slot = 2u8;
    let mut asm = Asm::new();

    // TLOAD lock check with revert guard.
    asm.push(&[lock_slot]);
    asm.op(0x5c); // TLOAD
    asm.op(0x15); // ISZERO
    asm.push(&[0x00, 0x00]);
    let patch_pos = asm.pc() - 2;
    asm.op(0x57); // JUMPI to unlocked body
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd); // REVERT
    let body_pc = asm.pc();
    asm.op(0x5b); // JUMPDEST unlocked body
    asm.patch_u16(patch_pos, u16::try_from(body_pc).unwrap());

    // Acquire transient lock: TSTORE(lock_slot, 1).
    asm.push_u64(1);
    asm.push(&[lock_slot]);
    asm.op(0x5d); // TSTORE

    // Interaction.
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.push_u64(1);
    asm.op(0x33); // CALLER
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP

    // Effect after call (still a CEI ordering violation, but guarded).
    asm.push(&[]);
    asm.push_u64(1);
    asm.op(0x55); // SSTORE(slot 1, 0)

    // Release transient lock: TSTORE(lock_slot, 0).
    asm.push(&[]);
    asm.push(&[lock_slot]);
    asm.op(0x5d); // TSTORE
    asm.op(0x00);

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 1);
    assert_eq!(report.sites[0].target, CallTarget::Caller);
    assert!(report.has_post_call_sstore);
    assert!(report.has_reentrancy_guard);
}

#[test]
fn classic_sstore_reentrancy_lock_is_detected() {
    let lock_slot = 3u8;
    let mut asm = Asm::new();

    // Require sload(lock_slot) == 0, else revert.
    asm.push(&[lock_slot]);
    asm.op(0x54); // SLOAD
    asm.op(0x15); // ISZERO
    asm.push(&[0x00, 0x00]);
    let patch_pos = asm.pc() - 2;
    asm.op(0x57); // JUMPI to unlocked body
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd); // REVERT
    let body_pc = asm.pc();
    asm.op(0x5b); // JUMPDEST unlocked body
    asm.patch_u16(patch_pos, u16::try_from(body_pc).unwrap());

    // Acquire lock: SSTORE(lock_slot, 2).
    asm.push_u64(2);
    asm.push(&[lock_slot]);
    asm.op(0x55); // SSTORE

    // Interaction.
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.push_u64(1);
    asm.op(0x33); // CALLER
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP

    // Effect after call, then release lock: SSTORE(lock_slot, 1).
    asm.push(&[]);
    asm.push_u64(1);
    asm.op(0x55); // SSTORE(1, 0)
    asm.push_u64(1);
    asm.push(&[lock_slot]);
    asm.op(0x55); // SSTORE(lock_slot, 1)
    asm.op(0x00);

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 1);
    assert_eq!(report.sites[0].target, CallTarget::Caller);
    assert!(report.has_post_call_sstore);
    assert!(report.has_reentrancy_guard);
}

#[test]
fn arbitrary_user_controlled_delegatecall_is_flagged() {
    let mut asm = Asm::new();
    asm.push(&[]); // retSize
    asm.push(&[]); // retOffset
    asm.push(&[]); // argsSize
    asm.push(&[]); // argsOffset
    asm.push_u64(4);
    asm.op(0x35); // CALLDATALOAD(4) => first user argument
    asm.op(0x5a); // GAS
    asm.op(0xf4); // DELEGATECALL
    asm.op(0x50); // POP
    asm.op(0x00);

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 1);
    let site = &report.sites[0];
    assert_eq!(site.kind, ExternalCallKind::DelegateCall);
    assert_eq!(site.target, CallTarget::CallDataArg(0));
    assert_eq!(site.value, None);
    assert_eq!(site.selector, None);
    assert_eq!(site.return_checked, Some(false));
    assert!(!report.has_post_call_sstore);
    assert!(!report.has_reentrancy_guard);
}

#[test]
fn unchecked_low_level_call_is_flagged() {
    let target = [0x22u8; 20];
    let mut asm = Asm::new();
    asm.push(&[]); // retSize
    asm.push(&[]); // retOffset
    asm.push(&[]); // argsSize
    asm.push(&[]); // argsOffset
    asm.push(&[]); // value = 0
    asm.push(&target);
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP success without checking
    asm.op(0x00);

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 1);
    let site = &report.sites[0];
    assert_eq!(site.target, CallTarget::ConstAddress(target));
    assert_eq!(site.return_checked, Some(false));
    assert!(!report.has_post_call_sstore);
}

#[test]
fn staticcall_oracle_read_is_not_a_cei_violation() {
    let oracle = [0x33u8; 20];
    let mut asm = Asm::new();

    // Build calldata selector latestAnswer() = 0x50d25bcd.
    asm.push(&[0x50, 0xd2, 0x5b, 0xcd]);
    asm.push(&[0xe0]);
    asm.op(0x1b); // SHL(224, selector)
    asm.push_u64(0x80);
    asm.op(0x52); // MSTORE(0x80, selector_word)

    asm.push_u64(0x20); // retSize = 32
    asm.push(&[]); // retOffset = 0
    asm.push_u64(4); // argsSize = 4
    asm.push_u64(0x80); // argsOffset = 0x80
    asm.push(&oracle);
    asm.op(0x5a); // GAS
    asm.op(0xfa); // STATICCALL
    asm.op(0x50); // POP

    // A later SSTORE must not count as post-call state mutation for STATICCALL.
    asm.push(&[]);
    asm.push_u64(1);
    asm.op(0x55); // SSTORE(1, 0)
    asm.op(0x00);

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 1);
    let site = &report.sites[0];
    assert_eq!(site.kind, ExternalCallKind::StaticCall);
    assert_eq!(site.target, CallTarget::ConstAddress(oracle));
    assert_eq!(site.selector, Some([0x50, 0xd2, 0x5b, 0xcd]));
    assert_eq!(site.value, None);
    assert_eq!(site.return_checked, Some(false));
    assert!(!report.has_post_call_sstore);
    assert!(!report.has_reentrancy_guard);
}

#[test]
fn recognizes_callcode_create_create2_and_selfdestruct() {
    let mut asm = Asm::new();

    // CALLCODE with nonzero value and constant target.
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.push_u64(1);
    asm.push(&[0x44; 20]);
    asm.op(0x5a);
    asm.op(0xf2); // CALLCODE
    asm.op(0x50);

    // CREATE: push size, offset, value.
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xf0); // CREATE
    asm.op(0x50);

    // CREATE2: push salt, size, offset, value.
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xf5); // CREATE2
    asm.op(0x50);

    // SELFDESTRUCT beneficiary = CALLER.
    asm.op(0x33);
    asm.op(0xff); // SELFDESTRUCT

    let report = run_analysis(&asm.into_bytes(), 0);
    assert_eq!(report.sites.len(), 4);
    let kinds: Vec<ExternalCallKind> = report.sites.iter().map(|site| site.kind).collect();
    assert_eq!(
        kinds,
        vec![
            ExternalCallKind::CallCode,
            ExternalCallKind::Create,
            ExternalCallKind::Create2,
            ExternalCallKind::SelfDestruct,
        ]
    );
    assert_eq!(report.sites[0].target, CallTarget::ConstAddress([0x44; 20]));
    assert_eq!(report.sites[0].value, Some(ValueTransfer::NonZero));
    assert_eq!(report.sites[1].target, CallTarget::Dynamic);
    assert_eq!(report.sites[2].target, CallTarget::Dynamic);
    assert_eq!(report.sites[3].target, CallTarget::Caller);
    assert_eq!(report.sites[3].return_checked, None);
    assert!(report.sites.iter().all(|site| site.block_pc == 0));
}

#[test]
fn malformed_truncated_and_empty_bytecode_are_deterministic_and_panic_free() {
    let empty = run_analysis(&[], 0);
    assert!(empty.sites.is_empty());
    assert!(!empty.has_post_call_sstore);
    assert!(!empty.has_reentrancy_guard);
    assert_eq!(empty, run_analysis(&[], 0));

    // CALL with an empty stack: every operand is underflow `Unknown`.
    let underflow = [0xf1u8];
    let first = run_analysis(&underflow, 0);
    let second = run_analysis(&underflow, 0);
    assert_eq!(first, second);
    assert_eq!(first.sites.len(), 1);
    assert_eq!(first.sites[0].kind, ExternalCallKind::Call);
    assert_eq!(first.sites[0].target, CallTarget::Dynamic);
    assert_eq!(first.sites[0].value, Some(ValueTransfer::Dynamic));
    assert_eq!(first.sites[0].selector, None);
    assert_eq!(first.sites[0].return_checked, Some(false));

    // Truncated PUSH32 followed by unknown opcode and malformed jump.
    let truncated = [0x7fu8, 0xaa, 0xbb, 0x56, 0x0c, 0xff];
    let truncated_report = run_analysis(&truncated, 0);
    assert_eq!(truncated_report, run_analysis(&truncated, 0));

    // Entry pc outside any block yields an empty report.
    let missing_entry = run_analysis(&underflow, 0xbeef);
    assert!(missing_entry.sites.is_empty());
    assert!(!missing_entry.has_post_call_sstore);
    assert!(!missing_entry.has_reentrancy_guard);
}

#[test]
fn cyclic_cfg_terminates_deterministically() {
    // 0: JUMPDEST; 1: PUSH1 0x00; 3: JUMP -> jumps back to pc 0.
    let cyclic = [0x5b, 0x60, 0x00, 0x56];
    let insns = disassemble(&cyclic);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(cfg.blocks.len(), 1);
    assert_eq!(cfg.blocks.get(&0).unwrap().edges.len(), 1);
    assert_eq!(cfg.blocks.get(&0).unwrap().edges[0].kind, EdgeKind::Jump);

    let first = analyze_external_calls(&insns, &cfg, 0);
    let second = analyze_external_calls(&insns, &cfg, 0);
    assert_eq!(first, second);
    assert!(first.sites.is_empty());
    assert!(!first.has_post_call_sstore);
    assert!(!first.has_reentrancy_guard);
}
