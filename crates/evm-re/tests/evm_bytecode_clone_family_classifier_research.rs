//! Offline research prototype: multi-feature EVM bytecode clone-family and upgrade-lineage
//! clustering engine. This test file is intentionally self-contained and never touches `src/`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;
use std::time::Instant;
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Minimal opcode constants used by the synthetic bytecode assembler.
// ---------------------------------------------------------------------------

const OP_STOP: u8 = 0x00;
const OP_ADD: u8 = 0x01;
const OP_MUL: u8 = 0x02;
const OP_SUB: u8 = 0x03;
const OP_DIV: u8 = 0x04;
const OP_LT: u8 = 0x10;
const OP_GT: u8 = 0x11;
const OP_EQ: u8 = 0x14;
const OP_ISZERO: u8 = 0x15;
const OP_XOR: u8 = 0x18;
const OP_SHR: u8 = 0x1c;
const OP_KECCAK256: u8 = 0x20;
const OP_CALLDATALOAD: u8 = 0x35;
const OP_CALLDATASIZE: u8 = 0x36;
const OP_TIMESTAMP: u8 = 0x42;
const OP_NUMBER: u8 = 0x43;
const OP_POP: u8 = 0x50;
const OP_MLOAD: u8 = 0x51;
const OP_MSTORE: u8 = 0x52;
const OP_SLOAD: u8 = 0x54;
const OP_JUMP: u8 = 0x56;
const OP_JUMPI: u8 = 0x57;
const OP_JUMPDEST: u8 = 0x5b;
const OP_PUSH0: u8 = 0x5f;
const OP_DUP1: u8 = 0x80;
const OP_DUP2: u8 = 0x81;
const OP_SWAP1: u8 = 0x90;
const OP_LOG1: u8 = 0xa1;
const OP_RETURN: u8 = 0xf3;
const OP_DELEGATECALL: u8 = 0xf4;
const OP_REVERT: u8 = 0xfd;
const OP_INVALID: u8 = 0xfe;
const OP_SELFDESTRUCT: u8 = 0xff;

const MAX_CBOR_AUXDATA: usize = 1024;
const MAX_REACHABLE_BLOCKS: usize = 65_536;

// ---------------------------------------------------------------------------
// Keccak-256 selectors verified in unit tests.
// ---------------------------------------------------------------------------

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

fn selector(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

const SELECTOR_FIXTURES: &[(&str, &str)] = &[
    ("totalSupply()", "0x18160ddd"),
    ("balanceOf(address)", "0x70a08231"),
    ("transfer(address,uint256)", "0xa9059cbb"),
    ("transferFrom(address,address,uint256)", "0x23b872dd"),
    ("approve(address,uint256)", "0x095ea7b3"),
    ("allowance(address,address)", "0xdd62ed3e"),
    ("decimals()", "0x313ce567"),
    ("DOMAIN_SEPARATOR()", "0x3644e515"),
    ("mint(address,uint256)", "0x40c10f19"),
    ("burn(uint256)", "0x42966c68"),
    ("asset()", "0x38d52e0f"),
    ("totalAssets()", "0x01e1d114"),
    ("convertToShares(uint256)", "0xc6e6f592"),
    ("convertToAssets(uint256)", "0x07a2d13a"),
    ("deposit(uint256,address)", "0x6e553f65"),
    ("redeem(uint256,address,address)", "0xba087652"),
    ("maxWithdraw(address)", "0xce96cb77"),
    ("setFee(uint256)", "0x69fe0e2d"),
    ("feeRecipient()", "0x46904840"),
    (
        "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
        "0x38ed1739",
    ),
    (
        "swapTokensForExactTokens(uint256,uint256,address[],address,uint256)",
        "0x8803dbee",
    ),
    (
        "addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)",
        "0xe8e33700",
    ),
    (
        "removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)",
        "0xbaa2abde",
    ),
    ("getAmountsOut(uint256,address[])", "0xd06ca61f"),
    ("quote(uint256,uint256,uint256)", "0xad615dec"),
    (
        "swapExactETHForTokens(uint256,address[],address,uint256)",
        "0x7ff36ab5",
    ),
    (
        "swapExactTokensForETH(uint256,uint256,address[],address,uint256)",
        "0x18cbafe5",
    ),
    ("implementation()", "0x5c60da1b"),
    ("proxiableUUID()", "0x52d1902d"),
    ("upgradeTo(address)", "0x3659cfe6"),
    ("upgradeToAndCall(address,bytes)", "0x4f1ef286"),
    ("owner()", "0x8da5cb5b"),
    ("transferOwnership(address)", "0xf2fde38b"),
    ("pendingAdmin()", "0x26782247"),
    ("acceptAdmin()", "0x0e18b681"),
    ("changeAdmin(address)", "0x8f283970"),
    ("getOwners()", "0xa0e67e2b"),
    ("getThreshold()", "0xe75235b8"),
    ("isOwner(address)", "0x2f54bf6e"),
    ("addOwnerWithThreshold(address,uint256)", "0x0d582f13"),
    ("changeThreshold(uint256)", "0x694e80c3"),
    ("enableModule(address)", "0x610b5925"),
    ("disableModule(address,address)", "0xe009cfde"),
    ("getModulesPaginated(address,uint256)", "0xcc2f8452"),
    (
        "execTransactionFromModule(address,uint256,bytes,uint8)",
        "0x468721a7",
    ),
    ("propose(address[],uint256[],bytes[],string)", "0x7d5e81e2"),
    ("castVote(uint256,bool)", "0x15373e3d"),
    ("execute(uint256)", "0xfe0d94c1"),
    ("state(uint256)", "0x3e4f49e6"),
    ("quorum(uint256)", "0xf8ce560a"),
    ("proposalThreshold()", "0xb58131b0"),
    (
        "queueTransaction(address,uint256,bytes,uint256)",
        "0x8e361cdf",
    ),
    (
        "executeTransaction(address,uint256,bytes,uint256)",
        "0x06a41d09",
    ),
    (
        "cancelTransaction(address,uint256,bytes,uint256)",
        "0x5b26b108",
    ),
];

// ---------------------------------------------------------------------------
// Disassembler, CBOR auxdata stripping, reachable CFG, normalized tokens.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Insn {
    pc: usize,
    op: u8,
    imm: [u8; 32],
    imm_len: usize,
}

impl Insn {
    fn imm(&self) -> &[u8] {
        &self.imm[..self.imm_len]
    }
}

fn disassemble(code: &[u8]) -> Vec<Insn> {
    let mut out = Vec::with_capacity(code.len() / 2);
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let imm_len = if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
        let mut imm = [0u8; 32];
        let available = (code.len() - (pc + 1)).min(imm_len);
        imm[..available].copy_from_slice(&code[pc + 1..pc + 1 + available]);
        out.push(Insn {
            pc,
            op,
            imm,
            imm_len,
        });
        pc += 1 + imm_len;
    }
    out
}

#[derive(Clone, Copy, Debug)]
enum CborError {
    Eof,
    Invalid,
}

fn cbor_read_argument(buf: &[u8], pos: &mut usize, additional: u8) -> Result<u64, CborError> {
    match additional {
        0..=23 => Ok(additional as u64),
        24 => {
            let v = *buf.get(*pos).ok_or(CborError::Eof)? as u64;
            *pos += 1;
            Ok(v)
        }
        25 => {
            let end = (*pos).checked_add(2).ok_or(CborError::Invalid)?;
            if end > buf.len() {
                return Err(CborError::Eof);
            }
            let mut raw = [0u8; 2];
            raw.copy_from_slice(&buf[*pos..end]);
            *pos = end;
            Ok(u16::from_be_bytes(raw) as u64)
        }
        26 => {
            let end = (*pos).checked_add(4).ok_or(CborError::Invalid)?;
            if end > buf.len() {
                return Err(CborError::Eof);
            }
            let mut raw = [0u8; 4];
            raw.copy_from_slice(&buf[*pos..end]);
            *pos = end;
            Ok(u32::from_be_bytes(raw) as u64)
        }
        27 => {
            let end = (*pos).checked_add(8).ok_or(CborError::Invalid)?;
            if end > buf.len() {
                return Err(CborError::Eof);
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&buf[*pos..end]);
            *pos = end;
            Ok(u64::from_be_bytes(raw))
        }
        _ => Err(CborError::Invalid),
    }
}

fn skip_cbor_item(buf: &[u8], pos: &mut usize, depth: usize) -> Result<(), CborError> {
    if depth > 64 {
        return Err(CborError::Invalid);
    }
    let byte = *buf.get(*pos).ok_or(CborError::Eof)?;
    *pos += 1;
    let major = byte >> 5;
    let additional = byte & 0x1f;
    let value = cbor_read_argument(buf, pos, additional)?;
    match major {
        0 | 1 => Ok(()),
        2 | 3 => {
            let len = usize::try_from(value).map_err(|_| CborError::Invalid)?;
            let end = (*pos).checked_add(len).ok_or(CborError::Invalid)?;
            if end > buf.len() {
                return Err(CborError::Eof);
            }
            *pos = end;
            Ok(())
        }
        4 => {
            for _ in 0..value {
                skip_cbor_item(buf, pos, depth + 1)?;
            }
            Ok(())
        }
        5 => {
            for _ in 0..value {
                skip_cbor_item(buf, pos, depth + 1)?;
                skip_cbor_item(buf, pos, depth + 1)?;
            }
            Ok(())
        }
        6 => skip_cbor_item(buf, pos, depth + 1),
        7 => {
            if (28..=31).contains(&additional) {
                Err(CborError::Invalid)
            } else {
                Ok(())
            }
        }
        _ => Err(CborError::Invalid),
    }
}

fn is_known_metadata_key(key: &[u8]) -> bool {
    matches!(
        key,
        b"ipfs" | b"bzzr0" | b"bzzr1" | b"solc" | b"experimental" | b"vyper"
    )
}

fn is_valid_cbor_metadata(tail: &[u8]) -> bool {
    let Some(&first) = tail.first() else {
        return false;
    };
    // Solidity/Vyper auxdata is always a CBOR map. Arrays and other well-formed CBOR values can
    // appear accidentally at the end of ordinary bytecode, so reject them outright.
    if (first >> 5) != 5 {
        return false;
    }
    let mut pos = 1usize;
    let count = match cbor_read_argument(tail, &mut pos, first & 0x1f) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let mut has_known_key = false;
    for _ in 0..count {
        let Some(&key_head) = tail.get(pos) else {
            return false;
        };
        if (key_head >> 5) != 3 {
            return false;
        }
        pos += 1;
        let key_len = match cbor_read_argument(tail, &mut pos, key_head & 0x1f) {
            Ok(value) => value,
            Err(_) => return false,
        };
        let Ok(key_len) = usize::try_from(key_len) else {
            return false;
        };
        let Some(key_end) = pos.checked_add(key_len) else {
            return false;
        };
        if key_end > tail.len() {
            return false;
        }
        let key = &tail[pos..key_end];
        if std::str::from_utf8(key).is_err() {
            return false;
        }
        if is_known_metadata_key(key) {
            has_known_key = true;
        }
        pos = key_end;
        if skip_cbor_item(tail, &mut pos, 1).is_err() {
            return false;
        }
    }
    pos == tail.len() && has_known_key
}

fn strip_cbor_auxdata(raw: &[u8]) -> &[u8] {
    if raw.len() < 4 {
        return raw;
    }
    let cbor_len = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]) as usize;
    if !(4..=MAX_CBOR_AUXDATA).contains(&cbor_len) || cbor_len + 2 > raw.len() {
        return raw;
    }
    let start = raw.len() - 2 - cbor_len;
    if start == 0 {
        return raw;
    }
    let tail = &raw[start..raw.len() - 2];
    if is_valid_cbor_metadata(tail) {
        &raw[..start]
    } else {
        raw
    }
}

#[derive(Clone, Debug)]
struct Block {
    start_insn: usize,
    end_insn: usize,
    targets: Vec<usize>,
    fallthrough: Option<usize>,
}

fn is_terminator(op: u8) -> bool {
    matches!(
        op,
        OP_STOP | OP_JUMP | OP_JUMPI | OP_RETURN | OP_REVERT | OP_INVALID | OP_SELFDESTRUCT
    )
}

fn static_jump_target(insns: &[Insn], block_start: usize, jump_idx: usize) -> Option<usize> {
    if jump_idx <= block_start {
        return None;
    }
    let prev = &insns[jump_idx - 1];
    if !(0x60..=0x7f).contains(&prev.op) {
        return None;
    }
    let imm = prev.imm();
    if imm.is_empty() || imm.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    for &byte in imm {
        value = (value << 8) | byte as u64;
    }
    usize::try_from(value).ok()
}

fn build_blocks(insns: &[Insn]) -> Vec<Block> {
    if insns.is_empty() {
        return Vec::new();
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);
    for (idx, insn) in insns.iter().enumerate() {
        if insn.op == OP_JUMPDEST {
            leaders.insert(idx);
        }
        if is_terminator(insn.op) && idx + 1 < insns.len() {
            leaders.insert(idx + 1);
        }
    }
    let starts: Vec<usize> = leaders.into_iter().collect();
    let pc_to_idx: BTreeMap<usize, usize> = starts
        .iter()
        .enumerate()
        .map(|(idx, &insn_idx)| (insns[insn_idx].pc, idx))
        .collect();
    let mut blocks = Vec::with_capacity(starts.len());
    for (block_idx, &start_idx) in starts.iter().enumerate() {
        let end_idx = starts.get(block_idx + 1).copied().unwrap_or(insns.len());
        if start_idx >= end_idx {
            continue;
        }
        let last_idx = end_idx - 1;
        let last = &insns[last_idx];
        let mut target_pcs = Vec::new();
        match last.op {
            OP_JUMP => {
                if let Some(target) = static_jump_target(insns, start_idx, last_idx) {
                    target_pcs.push(target);
                }
            }
            OP_JUMPI => {
                if let Some(target) = static_jump_target(insns, start_idx, last_idx) {
                    target_pcs.push(target);
                }
                if end_idx < insns.len() {
                    target_pcs.push(insns[end_idx].pc);
                }
            }
            OP_STOP | OP_RETURN | OP_REVERT | OP_INVALID | OP_SELFDESTRUCT => {}
            _ => {
                if !is_terminator(last.op) && end_idx < insns.len() {
                    target_pcs.push(insns[end_idx].pc);
                }
            }
        }
        let mut targets: Vec<usize> = target_pcs
            .into_iter()
            .filter_map(|pc| pc_to_idx.get(&pc).copied())
            .collect();
        targets.sort_unstable();
        targets.dedup();
        let fallthrough =
            if end_idx < insns.len() && (last.op == OP_JUMPI || !is_terminator(last.op)) {
                pc_to_idx.get(&insns[end_idx].pc).copied()
            } else {
                None
            };
        blocks.push(Block {
            start_insn: start_idx,
            end_insn: end_idx,
            targets,
            fallthrough,
        });
    }
    blocks
}

fn reachable_blocks(blocks: &[Block]) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if !blocks.is_empty() {
        visited.insert(0usize);
        queue.push_back(0usize);
    }
    while let Some(block_idx) = queue.pop_front() {
        if visited.len() >= MAX_REACHABLE_BLOCKS {
            break;
        }
        let Some(block) = blocks.get(block_idx) else {
            continue;
        };
        for &target in &block.targets {
            if target < blocks.len() && visited.insert(target) {
                queue.push_back(target);
            }
        }
    }
    visited
}

const TOK_OP_BASE: u64 = 0x0000_0000_0000_0000;
const TOK_SMALL_BASE: u64 = 0x0001_0000_0000_0000;
const TOK_SELECTOR_BASE: u64 = 0x0002_0000_0000_0000;
const TOK_MASK_BASE: u64 = 0x0003_0000_0000_0000;
const TOK_JUMP_TARGET: u64 = 0x0004_0000_0000_0000;
const TOK_PUSH_IMM: u64 = 0x0005_0000_0000_0000;
const TOK_BLOCK_SEP: u64 = u64::MAX - 1;
const SHINGLE_PAD: u64 = u64::MAX;

type Shingle = (u64, u64, u64);

fn normalize_token(insn: &Insn, next_is_jump: bool) -> u64 {
    let op = insn.op;
    if op == OP_PUSH0 {
        return TOK_OP_BASE + op as u64;
    }
    if (0x60..=0x7f).contains(&op) {
        if next_is_jump {
            return TOK_JUMP_TARGET;
        }
        let imm = insn.imm();
        let len = imm.len();
        if len == 4 {
            let value = u32::from_be_bytes([imm[0], imm[1], imm[2], imm[3]]);
            if value == 0xffff_ffff {
                return TOK_MASK_BASE + len as u64;
            }
            return TOK_SELECTOR_BASE + value as u64;
        }
        if imm.iter().all(|&byte| byte == 0xff) {
            return TOK_MASK_BASE + len as u64;
        }
        // Leading-zero type masks in compiler output are widened to a full 32-byte word.
        // Shorter leading-zero immediates are addresses/immutables or small constants and must
        // stay width-normalized rather than being mistaken for masks.
        if len == 32
            && let Some(first_nonzero) = imm.iter().position(|&byte| byte != 0)
            && imm[first_nonzero..].iter().all(|&byte| byte == 0xff)
        {
            return TOK_MASK_BASE + len as u64;
        }
        if len <= 8 {
            let mut value = 0u64;
            for &byte in imm {
                value = (value << 8) | byte as u64;
            }
            if value <= 0xff {
                return TOK_SMALL_BASE + value;
            }
        }
        return TOK_PUSH_IMM;
    }
    TOK_OP_BASE + op as u64
}

fn normalize_block_tokens(slice: &[Insn]) -> Vec<u64> {
    let mut out = Vec::with_capacity(slice.len());
    for (idx, insn) in slice.iter().enumerate() {
        let next_is_jump = slice
            .get(idx + 1)
            .is_some_and(|next| next.op == OP_JUMP || next.op == OP_JUMPI);
        out.push(normalize_token(insn, next_is_jump));
    }
    out
}

fn add_ngrams(tokens: &[u64], counts: &mut BTreeMap<Shingle, u32>) {
    match tokens.len() {
        0 => {}
        1 => {
            *counts
                .entry((tokens[0], SHINGLE_PAD, SHINGLE_PAD))
                .or_insert(0) += 1;
        }
        2 => {
            *counts
                .entry((tokens[0], tokens[1], SHINGLE_PAD))
                .or_insert(0) += 1;
        }
        _ => {
            for window in tokens.windows(3) {
                *counts.entry((window[0], window[1], window[2])).or_insert(0) += 1;
            }
        }
    }
}

fn fnv_init() -> u64 {
    0xcbf2_9ce4_8422_2325
}

fn fnv_mix(hash: &mut u64, value: u64) {
    for byte in value.to_le_bytes() {
        *hash ^= byte as u64;
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn hash_block_tokens(tokens: &[u64]) -> u64 {
    let mut hash = fnv_init();
    fnv_mix(&mut hash, tokens.len() as u64);
    for &token in tokens {
        fnv_mix(&mut hash, token);
    }
    hash
}

fn compute_wl(
    block_tokens: &[Vec<u64>],
    adjacency: &[Vec<usize>],
    rounds: usize,
) -> BTreeMap<u64, u32> {
    let mut colors: Vec<u64> = block_tokens.iter().map(|t| hash_block_tokens(t)).collect();
    for _ in 0..rounds {
        let mut next = Vec::with_capacity(colors.len());
        for (idx, &color) in colors.iter().enumerate() {
            let mut neighbor_colors: Vec<u64> = adjacency
                .get(idx)
                .map(|neighbors| neighbors.iter().map(|&n| colors[n]).collect())
                .unwrap_or_default();
            neighbor_colors.sort_unstable();
            let mut hash = fnv_init();
            fnv_mix(&mut hash, color);
            fnv_mix(&mut hash, neighbor_colors.len() as u64);
            for neighbor_color in neighbor_colors {
                fnv_mix(&mut hash, neighbor_color);
            }
            next.push(hash);
        }
        colors = next;
    }
    let mut counts = BTreeMap::new();
    for color in colors {
        *counts.entry(color).or_insert(0) += 1;
    }
    counts
}

fn dispatcher_spine(blocks: &[Block]) -> BTreeSet<usize> {
    let mut spine = BTreeSet::new();
    let mut cursor = Some(0usize);
    while let Some(idx) = cursor {
        if idx >= blocks.len() || !spine.insert(idx) {
            break;
        }
        cursor = blocks[idx].fallthrough;
    }
    spine
}

fn is_selector_comparison_operand(slice: &[Insn], idx: usize) -> bool {
    for insn in slice.iter().skip(idx + 1).take(3) {
        if matches!(insn.op, OP_EQ | OP_SUB | OP_XOR) {
            return true;
        }
        if (0x5f..=0x7f).contains(&insn.op) || is_terminator(insn.op) {
            return false;
        }
    }
    false
}

#[derive(Clone, Debug)]
struct ContractFeatures {
    raw_len: usize,
    exec_len: usize,
    reachable_block_count: usize,
    reachable_insn_count: usize,
    normalized_program: Vec<u64>,
    ngram_counts: BTreeMap<Shingle, u32>,
    cfg_wl: BTreeMap<u64, u32>,
    selectors: BTreeSet<[u8; 4]>,
}

fn analyze_contract(raw: &[u8]) -> ContractFeatures {
    let exec = strip_cbor_auxdata(raw);
    let insns = disassemble(exec);
    let blocks = build_blocks(&insns);
    let spine = dispatcher_spine(&blocks);
    let reachable = reachable_blocks(&blocks);
    let reachable_vec: Vec<usize> = reachable.iter().copied().collect();
    let old_to_new: BTreeMap<usize, usize> = reachable_vec
        .iter()
        .enumerate()
        .map(|(new_idx, &old_idx)| (old_idx, new_idx))
        .collect();

    let mut block_tokens = Vec::with_capacity(reachable_vec.len());
    let mut normalized_program = Vec::new();
    let mut ngram_counts = BTreeMap::new();
    let mut selectors = BTreeSet::new();
    let mut reachable_insn_count = 0usize;

    for &block_idx in &reachable_vec {
        let Some(block) = blocks.get(block_idx) else {
            continue;
        };
        let slice = &insns[block.start_insn..block.end_insn];
        reachable_insn_count += slice.len();
        let tokens = normalize_block_tokens(slice);
        normalized_program.extend_from_slice(&tokens);
        normalized_program.push(TOK_BLOCK_SEP);
        add_ngrams(&tokens, &mut ngram_counts);
        let ends_with_jumpi = slice.last().is_some_and(|insn| insn.op == OP_JUMPI);
        let block_has_data_consumer = slice.iter().any(|insn| {
            matches!(
                insn.op,
                OP_MSTORE
                    | 0x53
                    | 0xf1
                    | 0xf2
                    | OP_DELEGATECALL
                    | 0xfa
                    | OP_RETURN
                    | OP_REVERT
                    | 0xa0..=0xa4
            )
        });
        let on_dispatcher_spine = spine.contains(&block_idx);
        for (idx, insn) in slice.iter().enumerate() {
            if insn.op != 0x63 || insn.imm_len != 4 {
                continue;
            }
            let comparison_operand = is_selector_comparison_operand(slice, idx);
            let dispatcher_selector = on_dispatcher_spine && comparison_operand && ends_with_jumpi;
            let isolated_push4 = !on_dispatcher_spine
                && !comparison_operand
                && !ends_with_jumpi
                && !block_has_data_consumer;
            if dispatcher_selector || isolated_push4 {
                let value: [u8; 4] = [insn.imm[0], insn.imm[1], insn.imm[2], insn.imm[3]];
                if value != [0u8; 4] && value != [0xff; 4] {
                    selectors.insert(value);
                }
            }
        }
        block_tokens.push(tokens);
    }

    let mut adjacency = vec![Vec::new(); reachable_vec.len()];
    for (new_idx, &old_idx) in reachable_vec.iter().enumerate() {
        if let Some(block) = blocks.get(old_idx) {
            for &target in &block.targets {
                if let Some(&new_target) = old_to_new.get(&target) {
                    adjacency[new_idx].push(new_target);
                }
            }
            adjacency[new_idx].sort_unstable();
            adjacency[new_idx].dedup();
        }
    }
    let cfg_wl = compute_wl(&block_tokens, &adjacency, 2);

    ContractFeatures {
        raw_len: raw.len(),
        exec_len: exec.len(),
        reachable_block_count: reachable_vec.len(),
        reachable_insn_count,
        normalized_program,
        ngram_counts,
        cfg_wl,
        selectors,
    }
}

// ---------------------------------------------------------------------------
// Pairwise similarity, verdicts, clustering and JSON report.
// ---------------------------------------------------------------------------

fn sanitize_score(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn multiset_jaccard<K: Ord>(a: &BTreeMap<K, u32>, b: &BTreeMap<K, u32>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let mut intersection = 0u64;
    let mut union = 0u64;
    for (key, &va) in a {
        let vb = b.get(key).copied().unwrap_or(0);
        intersection += va.min(vb) as u64;
        union += va.max(vb) as u64;
    }
    for (key, &vb) in b {
        if !a.contains_key(key) {
            union += vb as u64;
        }
    }
    if union == 0 {
        1.0
    } else {
        sanitize_score(intersection as f64 / union as f64)
    }
}

fn multiset_cosine<K: Ord>(a: &BTreeMap<K, u32>, b: &BTreeMap<K, u32>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    for (key, &va) in a {
        let va = va as f64;
        norm_a += va * va;
        if let Some(&vb) = b.get(key) {
            dot += va * vb as f64;
        }
    }
    for &vb in b.values() {
        let vb = vb as f64;
        norm_b += vb * vb;
    }
    if norm_a == 0.0 || norm_b == 0.0 {
        0.0
    } else {
        sanitize_score(dot / (norm_a.sqrt() * norm_b.sqrt()))
    }
}

fn set_jaccard(a: &BTreeSet<[u8; 4]>, b: &BTreeSet<[u8; 4]>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let intersection = a.intersection(b).count();
    let union = a.len() + b.len() - intersection;
    if union == 0 {
        1.0
    } else {
        sanitize_score(intersection as f64 / union as f64)
    }
}

fn set_containment(a: &BTreeSet<[u8; 4]>, b: &BTreeSet<[u8; 4]>) -> f64 {
    if a.is_empty() {
        return 0.0;
    }
    let intersection = a.intersection(b).count();
    sanitize_score(intersection as f64 / a.len() as f64)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Verdict {
    ExactClone,
    PatchUpgrade,
    ForkVariant,
    InterfaceCompatible,
    Unrelated,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PairMetrics {
    a: String,
    b: String,
    ngram_cosine: f64,
    ngram_jaccard: f64,
    cfg_wl_jaccard: f64,
    selector_jaccard: f64,
    selector_containment: f64,
    similarity_score: f64,
    verdict: Verdict,
}

fn features_equivalent(a: &ContractFeatures, b: &ContractFeatures) -> bool {
    (a.normalized_program == b.normalized_program && a.selectors == b.selectors)
        || (a.reachable_block_count == b.reachable_block_count
            && a.selectors == b.selectors
            && a.ngram_counts == b.ngram_counts
            && a.cfg_wl == b.cfg_wl)
}

fn classify_pair(a: &ContractFeatures, b: &ContractFeatures, metrics: &PairMetrics) -> Verdict {
    if features_equivalent(a, b) {
        return Verdict::ExactClone;
    }
    if !a.selectors.is_empty()
        && !b.selectors.is_empty()
        && metrics.selector_jaccard >= 0.70
        && metrics.cfg_wl_jaccard < 0.45
        && metrics.ngram_cosine < 0.55
    {
        return Verdict::InterfaceCompatible;
    }
    let child_larger = (
        b.normalized_program.len(),
        b.reachable_block_count,
        b.selectors.len(),
    ) > (
        a.normalized_program.len(),
        a.reachable_block_count,
        a.selectors.len(),
    );
    let patch_like = metrics.cfg_wl_jaccard >= 0.60
        && metrics.ngram_cosine >= 0.78
        && metrics.selector_containment >= 0.85
        && metrics.similarity_score >= 0.78;
    if patch_like && child_larger {
        return Verdict::PatchUpgrade;
    }
    if metrics.similarity_score >= 0.45
        || (metrics.cfg_wl_jaccard >= 0.55 && metrics.ngram_cosine >= 0.55)
        || (metrics.selector_jaccard >= 0.60 && metrics.cfg_wl_jaccard >= 0.30)
    {
        return Verdict::ForkVariant;
    }
    Verdict::Unrelated
}

fn pairwise_metrics(
    a_id: &str,
    a: &ContractFeatures,
    b_id: &str,
    b: &ContractFeatures,
) -> PairMetrics {
    let ngram_cosine = multiset_cosine(&a.ngram_counts, &b.ngram_counts);
    let ngram_jaccard = multiset_jaccard(&a.ngram_counts, &b.ngram_counts);
    let cfg_wl_jaccard = multiset_jaccard(&a.cfg_wl, &b.cfg_wl);
    let selector_jaccard = set_jaccard(&a.selectors, &b.selectors);
    let selector_containment = set_containment(&a.selectors, &b.selectors);
    let selectors_active = !(a.selectors.is_empty() && b.selectors.is_empty());
    let similarity_score = sanitize_score(if selectors_active {
        0.35 * ngram_cosine + 0.35 * cfg_wl_jaccard + 0.30 * selector_jaccard
    } else {
        (0.35 * ngram_cosine + 0.35 * cfg_wl_jaccard) / 0.70
    });
    let mut metrics = PairMetrics {
        a: a_id.to_string(),
        b: b_id.to_string(),
        ngram_cosine: sanitize_score(ngram_cosine),
        ngram_jaccard: sanitize_score(ngram_jaccard),
        cfg_wl_jaccard: sanitize_score(cfg_wl_jaccard),
        selector_jaccard: sanitize_score(selector_jaccard),
        selector_containment: sanitize_score(selector_containment),
        similarity_score,
        verdict: Verdict::Unrelated,
    };
    metrics.verdict = classify_pair(a, b, &metrics);
    metrics
}

struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            rank: vec![0; len],
        }
    }

    fn find(&mut self, mut idx: usize) -> usize {
        while self.parent[idx] != idx {
            self.parent[idx] = self.parent[self.parent[idx]];
            idx = self.parent[idx];
        }
        idx
    }

    fn union(&mut self, a: usize, b: usize) {
        let mut ra = self.find(a);
        let mut rb = self.find(b);
        if ra == rb {
            return;
        }
        if self.rank[ra] < self.rank[rb] {
            std::mem::swap(&mut ra, &mut rb);
        }
        self.parent[rb] = ra;
        if self.rank[ra] == self.rank[rb] {
            self.rank[ra] += 1;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LineageEdge {
    parent: String,
    child: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ContractSummary {
    id: String,
    family: String,
    variant: String,
    raw_len: usize,
    exec_len: usize,
    reachable_blocks: usize,
    reachable_instructions: usize,
    selector_count: usize,
    selectors: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ClusterReport {
    id: String,
    members: Vec<String>,
    size: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ClusteringMetrics {
    contract_count: usize,
    family_count: usize,
    cluster_count: usize,
    purity: f64,
    pairwise_precision: f64,
    pairwise_recall: f64,
    pairwise_f1: f64,
    true_positive_pairs: usize,
    false_positive_pairs: usize,
    false_negative_pairs: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ResearchReport {
    schema_version: u32,
    engine: String,
    contracts: Vec<ContractSummary>,
    pairs: Vec<PairMetrics>,
    clusters: Vec<ClusterReport>,
    metrics: ClusteringMetrics,
    lineage_edges: Vec<LineageEdge>,
}

fn build_report(entries: &[CorpusEntry]) -> ResearchReport {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|&a, &b| entries[a].id.cmp(&entries[b].id));
    let ordered: Vec<&CorpusEntry> = order.iter().map(|&idx| &entries[idx]).collect();
    let n = ordered.len();

    let mut pair_cache: BTreeMap<(usize, usize), PairMetrics> = BTreeMap::new();
    for i in 0..n {
        for j in 0..n {
            if i == j {
                continue;
            }
            let metrics = pairwise_metrics(
                &ordered[i].id,
                &ordered[i].features,
                &ordered[j].id,
                &ordered[j].features,
            );
            pair_cache.insert((i, j), metrics);
        }
    }
    let pairs: Vec<PairMetrics> = pair_cache.values().cloned().collect();

    let mut uf = UnionFind::new(n);
    for i in 0..n {
        for j in (i + 1)..n {
            let ab = &pair_cache[&(i, j)];
            let ba = &pair_cache[&(j, i)];
            if ab.verdict != Verdict::Unrelated || ba.verdict != Verdict::Unrelated {
                uf.union(i, j);
            }
        }
    }
    let roots: Vec<usize> = (0..n).map(|idx| uf.find(idx)).collect();
    let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, &root) in roots.iter().enumerate() {
        grouped.entry(root).or_default().push(idx);
    }
    let mut groups: Vec<Vec<usize>> = grouped.into_values().collect();
    for group in &mut groups {
        group.sort_unstable();
    }
    groups.sort_by_key(|group| group.first().copied().unwrap_or(usize::MAX));

    let clusters: Vec<ClusterReport> = groups
        .iter()
        .enumerate()
        .map(|(idx, group)| ClusterReport {
            id: format!("cluster-{:04}", idx + 1),
            members: group.iter().map(|&i| ordered[i].id.clone()).collect(),
            size: group.len(),
        })
        .collect();

    let mut correct = 0usize;
    for group in &groups {
        let mut family_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for &idx in group {
            *family_counts
                .entry(ordered[idx].family.as_str())
                .or_insert(0) += 1;
        }
        correct += family_counts.values().copied().max().unwrap_or(0);
    }
    let purity = if n == 0 {
        1.0
    } else {
        sanitize_score(correct as f64 / n as f64)
    };

    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_count = 0usize;
    for i in 0..n {
        for j in (i + 1)..n {
            let predicted_same = roots[i] == roots[j];
            let truth_same = ordered[i].family == ordered[j].family;
            match (predicted_same, truth_same) {
                (true, true) => tp += 1,
                (true, false) => fp += 1,
                (false, true) => fn_count += 1,
                (false, false) => {}
            }
        }
    }
    let pairwise_precision = if tp + fp == 0 {
        1.0
    } else {
        sanitize_score(tp as f64 / (tp + fp) as f64)
    };
    let pairwise_recall = if tp + fn_count == 0 {
        1.0
    } else {
        sanitize_score(tp as f64 / (tp + fn_count) as f64)
    };
    let pairwise_f1 = if pairwise_precision + pairwise_recall == 0.0 {
        0.0
    } else {
        sanitize_score(
            2.0 * pairwise_precision * pairwise_recall / (pairwise_precision + pairwise_recall),
        )
    };

    let mut eq_uf = UnionFind::new(n);
    for i in 0..n {
        for j in (i + 1)..n {
            if features_equivalent(&ordered[i].features, &ordered[j].features) {
                eq_uf.union(i, j);
            }
        }
    }
    let mut class_rep: BTreeMap<usize, usize> = BTreeMap::new();
    for idx in 0..n {
        let root = eq_uf.find(idx);
        class_rep
            .entry(root)
            .and_modify(|rep| *rep = (*rep).min(idx))
            .or_insert(idx);
    }
    let reps: Vec<usize> = class_rep.into_values().collect();
    let mut lineage_edges = Vec::new();
    for &a in &reps {
        for &b in &reps {
            if a == b || roots[a] != roots[b] {
                continue;
            }
            let metrics = &pair_cache[&(a, b)];
            if metrics.verdict == Verdict::PatchUpgrade {
                lineage_edges.push(LineageEdge {
                    parent: ordered[a].id.clone(),
                    child: ordered[b].id.clone(),
                });
            }
        }
    }
    lineage_edges.sort_by(|x, y| x.parent.cmp(&y.parent).then_with(|| x.child.cmp(&y.child)));

    let contracts = ordered
        .iter()
        .map(|entry| ContractSummary {
            id: entry.id.clone(),
            family: entry.family.clone(),
            variant: entry.variant.clone(),
            raw_len: entry.features.raw_len,
            exec_len: entry.features.exec_len,
            reachable_blocks: entry.features.reachable_block_count,
            reachable_instructions: entry.features.reachable_insn_count,
            selector_count: entry.features.selectors.len(),
            selectors: entry
                .features
                .selectors
                .iter()
                .map(|sel| format!("0x{}", hex::encode(sel)))
                .collect(),
        })
        .collect();

    let family_count = ordered
        .iter()
        .map(|entry| entry.family.as_str())
        .collect::<BTreeSet<_>>()
        .len();

    ResearchReport {
        schema_version: 1,
        engine: "stage3-bytecode-clone-family-research".to_string(),
        contracts,
        pairs,
        clusters,
        metrics: ClusteringMetrics {
            contract_count: n,
            family_count,
            cluster_count: groups.len(),
            purity,
            pairwise_precision,
            pairwise_recall,
            pairwise_f1,
            true_positive_pairs: tp,
            false_positive_pairs: fp,
            false_negative_pairs: fn_count,
        },
        lineage_edges,
    }
}

fn report_to_json(report: &ResearchReport) -> String {
    serde_json::to_string_pretty(report).expect("research report serializes to JSON")
}

// ---------------------------------------------------------------------------
// Synthetic protocol-family bytecode generator.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Item {
    Op(u8),
    Push(Vec<u8>),
    Label(String),
    PushLabel(String),
}

fn op(byte: u8) -> Item {
    Item::Op(byte)
}

fn p1(value: u8) -> Item {
    Item::Push(vec![value])
}

fn p2_label(name: &str) -> Item {
    Item::PushLabel(name.to_string())
}

fn p4(sel: &[u8; 4]) -> Item {
    Item::Push(sel.to_vec())
}

fn seeded_bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for idx in 0..len {
        let value = seed
            .wrapping_mul(31)
            .wrapping_add((idx as u8).wrapping_mul(17))
            .wrapping_add(3);
        out.push(value);
    }
    if out.iter().all(|&byte| byte == 0xff) {
        out[0] = 0;
    }
    out
}

fn p20(seed: u8) -> Item {
    Item::Push(seeded_bytes(seed, 20))
}

fn p32(seed: u8) -> Item {
    Item::Push(seeded_bytes(seed.wrapping_add(7), 32))
}

fn label(name: &str) -> Item {
    Item::Label(name.to_string())
}

fn assemble(items: &[Item]) -> Vec<u8> {
    let mut labels = BTreeMap::new();
    let mut pc = 0usize;
    for item in items {
        match item {
            Item::Op(_) => pc += 1,
            Item::Push(imm) => pc += 1 + imm.len(),
            Item::PushLabel(_) => pc += 3,
            Item::Label(name) => {
                labels.insert(name.as_str(), pc);
            }
        }
    }
    let mut out = Vec::with_capacity(pc);
    for item in items {
        match item {
            Item::Op(byte) => out.push(*byte),
            Item::Push(imm) => {
                out.push(0x5f + imm.len() as u8);
                out.extend_from_slice(imm);
            }
            Item::PushLabel(name) => {
                let target = *labels.get(name.as_str()).expect("label exists");
                let value = u16::try_from(target).expect("synthetic target fits u16");
                out.push(0x61);
                out.extend_from_slice(&value.to_be_bytes());
            }
            Item::Label(_) => {}
        }
    }
    out
}

fn cbor_head(major: u8, value: usize) -> Vec<u8> {
    if value < 24 {
        vec![(major << 5) | value as u8]
    } else if value <= 0xff {
        vec![(major << 5) | 24, value as u8]
    } else {
        vec![(major << 5) | 25, (value >> 8) as u8, value as u8]
    }
}

fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = cbor_head(3, text.len());
    out.extend_from_slice(text.as_bytes());
    out
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(2, bytes.len());
    out.extend_from_slice(bytes);
    out
}

fn cbor_metadata(seed: u8, stuffed_selectors: &[[u8; 4]]) -> Vec<u8> {
    let mut pairs = vec![
        (cbor_text("ipfs"), cbor_bytes(&seeded_bytes(seed, 34))),
        (cbor_text("solc"), cbor_bytes(&[0, 8, seed])),
    ];
    if !stuffed_selectors.is_empty() {
        let mut bytes = Vec::new();
        for sel in stuffed_selectors {
            bytes.extend_from_slice(sel);
        }
        pairs.push((cbor_text("stuff"), cbor_bytes(&bytes)));
    }
    let mut out = cbor_head(5, pairs.len());
    for (key, value) in pairs {
        out.extend_from_slice(&key);
        out.extend_from_slice(&value);
    }
    out
}

fn append_cbor(code: &mut Vec<u8>, seed: u8, stuffed_selectors: &[[u8; 4]]) {
    let cbor = cbor_metadata(seed, stuffed_selectors);
    let len = u16::try_from(cbor.len()).expect("synthetic CBOR fits u16");
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
}

const ERC20_BASE: &[&str] = &[
    "totalSupply()",
    "balanceOf(address)",
    "transfer(address,uint256)",
    "transferFrom(address,address,uint256)",
    "approve(address,uint256)",
    "allowance(address,address)",
    "decimals()",
];
const ERC20_PATCH: &[&str] = &["DOMAIN_SEPARATOR()"];
const ERC20_FORK: &[&str] = &["mint(address,uint256)", "burn(uint256)"];

const ERC4626_BASE: &[&str] = &[
    "asset()",
    "totalAssets()",
    "convertToShares(uint256)",
    "convertToAssets(uint256)",
    "deposit(uint256,address)",
    "redeem(uint256,address,address)",
];
const ERC4626_PATCH: &[&str] = &["maxWithdraw(address)"];
const ERC4626_FORK: &[&str] = &["setFee(uint256)", "feeRecipient()"];

const ROUTER_BASE: &[&str] = &[
    "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
    "swapTokensForExactTokens(uint256,uint256,address[],address,uint256)",
    "addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)",
    "removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)",
    "getAmountsOut(uint256,address[])",
];
const ROUTER_PATCH: &[&str] = &["quote(uint256,uint256,uint256)"];
const ROUTER_FORK: &[&str] = &[
    "swapExactETHForTokens(uint256,address[],address,uint256)",
    "swapExactTokensForETH(uint256,uint256,address[],address,uint256)",
];

const UUPS_BASE: &[&str] = &[
    "implementation()",
    "proxiableUUID()",
    "upgradeTo(address)",
    "upgradeToAndCall(address,bytes)",
    "owner()",
];
const UUPS_PATCH: &[&str] = &["transferOwnership(address)"];
const UUPS_FORK: &[&str] = &["pendingAdmin()", "acceptAdmin()", "changeAdmin(address)"];

const SAFE_BASE: &[&str] = &[
    "getOwners()",
    "getThreshold()",
    "isOwner(address)",
    "addOwnerWithThreshold(address,uint256)",
    "changeThreshold(uint256)",
];
const SAFE_PATCH: &[&str] = &["enableModule(address)"];
const SAFE_FORK: &[&str] = &[
    "disableModule(address,address)",
    "getModulesPaginated(address,uint256)",
    "execTransactionFromModule(address,uint256,bytes,uint8)",
];

const GOVERNANCE_BASE: &[&str] = &[
    "propose(address[],uint256[],bytes[],string)",
    "castVote(uint256,bool)",
    "execute(uint256)",
    "state(uint256)",
    "quorum(uint256)",
];
const GOVERNANCE_PATCH: &[&str] = &["proposalThreshold()"];
const GOVERNANCE_FORK: &[&str] = &[
    "queueTransaction(address,uint256,bytes,uint256)",
    "executeTransaction(address,uint256,bytes,uint256)",
    "cancelTransaction(address,uint256,bytes,uint256)",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Erc20,
    Erc4626,
    Router,
    Uups,
    Safe,
    Governance,
}

impl Family {
    const ALL: [Family; 6] = [
        Family::Erc20,
        Family::Erc4626,
        Family::Router,
        Family::Uups,
        Family::Safe,
        Family::Governance,
    ];

    fn slug(self) -> &'static str {
        match self {
            Family::Erc20 => "erc20",
            Family::Erc4626 => "erc4626",
            Family::Router => "router",
            Family::Uups => "uups_proxy",
            Family::Safe => "safe_multisig",
            Family::Governance => "governance",
        }
    }

    fn base_sigs(self) -> &'static [&'static str] {
        match self {
            Family::Erc20 => ERC20_BASE,
            Family::Erc4626 => ERC4626_BASE,
            Family::Router => ROUTER_BASE,
            Family::Uups => UUPS_BASE,
            Family::Safe => SAFE_BASE,
            Family::Governance => GOVERNANCE_BASE,
        }
    }

    fn patch_sigs(self) -> &'static [&'static str] {
        match self {
            Family::Erc20 => ERC20_PATCH,
            Family::Erc4626 => ERC4626_PATCH,
            Family::Router => ROUTER_PATCH,
            Family::Uups => UUPS_PATCH,
            Family::Safe => SAFE_PATCH,
            Family::Governance => GOVERNANCE_PATCH,
        }
    }

    fn fork_sigs(self) -> &'static [&'static str] {
        match self {
            Family::Erc20 => ERC20_FORK,
            Family::Erc4626 => ERC4626_FORK,
            Family::Router => ROUTER_FORK,
            Family::Uups => UUPS_FORK,
            Family::Safe => SAFE_FORK,
            Family::Governance => GOVERNANCE_FORK,
        }
    }

    fn compare_style(self) -> u8 {
        match self {
            Family::Erc20 => 0,
            Family::Erc4626 => 1,
            Family::Router => 2,
            Family::Uups => 3,
            Family::Safe => 4,
            Family::Governance => 5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    Base,
    Clone,
    Patch,
    Fork,
    Vyper,
    Reordered,
}

impl Variant {
    fn slug(self) -> &'static str {
        match self {
            Variant::Base => "base",
            Variant::Clone => "clone_cbor_imm",
            Variant::Patch => "patch_upgrade",
            Variant::Fork => "fork_variant",
            Variant::Vyper => "vyper_reimpl",
            Variant::Reordered => "reordered_blocks",
        }
    }
}

fn variant_id(family: Family, variant: Variant) -> String {
    format!("{}_{}", family.slug(), variant.slug())
}

fn emit_prologue(items: &mut Vec<Item>, family: Family, is_vyper: bool, seed: u8) {
    if is_vyper {
        items.extend([
            p1(0x00),
            op(OP_CALLDATALOAD),
            p1(0xe0),
            op(OP_SHR),
            p1(0x01),
            op(OP_POP),
        ]);
        return;
    }
    items.extend([
        p1(0x80),
        p1(0x40),
        op(OP_MSTORE),
        p20(seed),
        op(OP_POP),
        p32(seed),
        op(OP_POP),
    ]);
    match family {
        Family::Erc20 => items.extend([
            p1(0x04),
            op(OP_CALLDATASIZE),
            op(OP_LT),
            p2_label("fallback"),
            op(OP_JUMPI),
        ]),
        Family::Erc4626 => items.extend([
            p1(0x40),
            p1(0x80),
            op(OP_MSTORE),
            p1(0x04),
            op(OP_CALLDATASIZE),
            op(OP_LT),
            p2_label("fallback"),
            op(OP_JUMPI),
        ]),
        Family::Router => items.extend([
            op(OP_CALLDATASIZE),
            p1(0x04),
            op(OP_LT),
            p2_label("fallback"),
            op(OP_JUMPI),
        ]),
        Family::Uups => {
            items.extend([
                p1(0x04),
                op(OP_CALLDATASIZE),
                op(OP_LT),
                p2_label("fallback"),
                op(OP_JUMPI),
                p1(0x00),
                op(OP_SLOAD),
                op(OP_POP),
            ]);
        }
        Family::Safe => items.extend([
            p1(0x00),
            op(OP_CALLDATALOAD),
            op(OP_POP),
            p1(0x04),
            op(OP_CALLDATASIZE),
            op(OP_LT),
            p2_label("fallback"),
            op(OP_JUMPI),
        ]),
        Family::Governance => items.extend([
            p1(0x04),
            op(OP_CALLDATASIZE),
            op(OP_LT),
            op(OP_ISZERO),
            p2_label("fallback"),
            op(OP_JUMPI),
        ]),
    }
}

fn emit_compare(items: &mut Vec<Item>, family: Family, is_vyper: bool, sel: [u8; 4], target: &str) {
    if is_vyper {
        items.extend([
            op(OP_DUP1),
            p4(&sel),
            op(OP_XOR),
            op(OP_ISZERO),
            p1(0x00),
            op(OP_EQ),
            p2_label(target),
            op(OP_JUMPI),
        ]);
        return;
    }
    match family.compare_style() {
        0 => items.extend([
            op(OP_DUP1),
            p4(&sel),
            op(OP_EQ),
            p2_label(target),
            op(OP_JUMPI),
        ]),
        1 => items.extend([
            p4(&sel),
            op(OP_DUP2),
            op(OP_EQ),
            p2_label(target),
            op(OP_JUMPI),
        ]),
        2 => items.extend([
            op(OP_DUP1),
            p4(&sel),
            op(OP_SUB),
            op(OP_ISZERO),
            p2_label(target),
            op(OP_JUMPI),
        ]),
        3 => items.extend([
            op(OP_DUP1),
            p4(&sel),
            op(OP_XOR),
            op(OP_ISZERO),
            p2_label(target),
            op(OP_JUMPI),
        ]),
        4 => items.extend([
            p4(&sel),
            op(OP_DUP2),
            op(OP_XOR),
            op(OP_ISZERO),
            p2_label(target),
            op(OP_JUMPI),
        ]),
        _ => items.extend([
            p4(&sel),
            op(OP_DUP2),
            op(OP_SUB),
            op(OP_ISZERO),
            p2_label(target),
            op(OP_JUMPI),
        ]),
    }
}

fn emit_body(items: &mut Vec<Item>, family: Family, is_vyper: bool, fork_mod: bool, idx: usize) {
    let idx_const = (idx as u8).wrapping_add(1);
    if is_vyper {
        let marker = match family {
            Family::Erc20 => 0x11,
            Family::Erc4626 => 0x21,
            Family::Router => 0x31,
            Family::Uups => 0x41,
            Family::Safe => 0x51,
            Family::Governance => 0x61,
        };
        items.extend([
            p1(marker),
            op(OP_POP),
            p1(marker.wrapping_add(1)),
            op(OP_POP),
            p1(marker.wrapping_add(2)),
            op(OP_POP),
            p1(idx_const),
            p1(0x00),
            op(OP_CALLDATALOAD),
            op(OP_DUP1),
            op(OP_SWAP1),
            op(OP_POP),
            p1(0x20),
            op(OP_MLOAD),
            p1(0x00),
            op(OP_MSTORE),
            p1(0x20),
            p1(0x00),
            op(OP_RETURN),
        ]);
        return;
    }
    match family {
        Family::Erc20 => items.extend([
            p1(idx_const),
            op(OP_CALLDATALOAD),
            p1(0x00),
            op(OP_SLOAD),
            op(OP_ADD),
            p1(0x00),
            op(OP_MSTORE),
        ]),
        Family::Erc4626 => items.extend([
            p1(idx_const),
            p1(0x02),
            op(OP_MUL),
            p1(0x03),
            op(OP_DIV),
            p1(0x00),
            op(OP_SLOAD),
            op(OP_XOR),
            p1(0x00),
            op(OP_MSTORE),
        ]),
        Family::Router => items.extend([
            p1(0x04),
            op(OP_CALLDATALOAD),
            p1(0x00),
            op(OP_CALLDATALOAD),
            op(OP_ADD),
            p1(idx_const),
            op(OP_XOR),
            p1(0x00),
            op(OP_MSTORE),
        ]),
        Family::Uups => items.extend([
            p1(0x00),
            op(OP_SLOAD),
            p1(0x00),
            op(OP_MSTORE),
            p1(0x20),
            p1(0x00),
            p1(0x00),
            p1(0x00),
            op(OP_DELEGATECALL),
            op(OP_POP),
            p1(0x20),
            p1(0x00),
            op(OP_MSTORE),
        ]),
        Family::Safe => items.extend([
            p1(0x00),
            op(OP_CALLDATALOAD),
            op(OP_KECCAK256),
            p1(idx_const),
            op(OP_SLOAD),
            op(OP_EQ),
            p1(0x00),
            op(OP_MSTORE),
            p1(0x20),
            p1(0x00),
            op(OP_LOG1),
            p1(0x20),
            p1(0x00),
            op(OP_MSTORE),
        ]),
        Family::Governance => items.extend([
            op(OP_TIMESTAMP),
            p1(idx_const),
            op(OP_NUMBER),
            op(OP_GT),
            p1(0x00),
            op(OP_SLOAD),
            op(OP_LT),
            p1(0x00),
            op(OP_MSTORE),
        ]),
    }
    if fork_mod {
        items.extend([
            p1(0x00),
            op(OP_POP),
            p1(0x20),
            op(OP_MLOAD),
            op(OP_SWAP1),
            op(OP_POP),
            p1(0x00),
            op(OP_POP),
        ]);
    }
    items.extend([p1(0x20), p1(0x00), op(OP_RETURN)]);
}

fn build_items(
    family: Family,
    sigs: &[&str],
    variant: Variant,
    is_vyper: bool,
    seed: u8,
) -> Vec<Item> {
    let mut items = Vec::new();
    emit_prologue(&mut items, family, is_vyper, seed);
    for (idx, sig) in sigs.iter().enumerate() {
        if idx == 0 && !is_vyper {
            items.extend([p1(0x00), op(OP_CALLDATALOAD), p1(0xe0), op(OP_SHR)]);
        }
        emit_compare(
            &mut items,
            family,
            is_vyper,
            selector(sig),
            &format!("fn_{idx}"),
        );
    }
    items.push(label("fallback"));
    items.push(op(OP_JUMPDEST));
    if is_vyper {
        items.extend([p1(0x00), p1(0x00), op(OP_REVERT)]);
    } else {
        items.extend([p1(0x00), op(OP_DUP1), op(OP_REVERT)]);
    }
    let base_len = family.base_sigs().len();
    let order: Vec<usize> = if variant == Variant::Reordered {
        (0..sigs.len()).rev().collect()
    } else {
        (0..sigs.len()).collect()
    };
    for idx in order {
        items.push(label(&format!("fn_{idx}")));
        items.push(op(OP_JUMPDEST));
        let fork_mod = variant == Variant::Fork && (idx == 1 || idx == 4 || idx >= base_len);
        emit_body(&mut items, family, is_vyper, fork_mod, idx);
    }
    items
}

fn build_bytecode(family: Family, variant: Variant, seed: u8) -> Vec<u8> {
    let mut sigs: Vec<&str> = family.base_sigs().to_vec();
    match variant {
        Variant::Patch => sigs.extend_from_slice(family.patch_sigs()),
        Variant::Fork => sigs.extend_from_slice(family.fork_sigs()),
        _ => {}
    }
    let is_vyper = variant == Variant::Vyper;
    let imm_seed = if variant == Variant::Clone {
        seed.wrapping_add(37)
    } else {
        seed
    };
    let items = build_items(family, &sigs, variant, is_vyper, imm_seed);
    let mut code = assemble(&items);
    let cbor_seed = if variant == Variant::Clone {
        seed.wrapping_add(91)
    } else {
        seed
    };
    append_cbor(&mut code, cbor_seed, &[]);
    code
}

#[derive(Clone, Debug)]
struct CorpusEntry {
    id: String,
    family: String,
    variant: String,
    raw: Vec<u8>,
    features: ContractFeatures,
}

fn make_entry(id: String, family: String, variant: String, raw: Vec<u8>) -> CorpusEntry {
    let features = analyze_contract(&raw);
    CorpusEntry {
        id,
        family,
        variant,
        raw,
        features,
    }
}

fn build_corpus() -> Vec<CorpusEntry> {
    let mut entries = Vec::new();
    for (idx, &family) in Family::ALL.iter().enumerate() {
        let seed = 11u8.wrapping_add((idx as u8).wrapping_mul(13));
        for variant in [Variant::Base, Variant::Clone, Variant::Patch, Variant::Fork] {
            let id = variant_id(family, variant);
            let raw = build_bytecode(family, variant, seed);
            entries.push(make_entry(
                id,
                family.slug().to_string(),
                variant.slug().to_string(),
                raw,
            ));
        }
        let alt = match family {
            Family::Erc20 | Family::Erc4626 => Variant::Vyper,
            _ => Variant::Reordered,
        };
        let id = variant_id(family, alt);
        let raw = build_bytecode(family, alt, seed);
        entries.push(make_entry(
            id,
            family.slug().to_string(),
            alt.slug().to_string(),
            raw,
        ));
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

static CORPUS: OnceLock<Vec<CorpusEntry>> = OnceLock::new();

fn corpus() -> &'static [CorpusEntry] {
    CORPUS.get_or_init(build_corpus)
}

fn find_entry<'a>(entries: &'a [CorpusEntry], id: &str) -> &'a CorpusEntry {
    entries
        .iter()
        .find(|entry| entry.id == id)
        .expect("corpus entry exists")
}

fn pair_between(entries: &[CorpusEntry], a_id: &str, b_id: &str) -> PairMetrics {
    let a = find_entry(entries, a_id);
    let b = find_entry(entries, b_id);
    pairwise_metrics(&a.id, &a.features, &b.id, &b.features)
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn keccak_selectors_match_all_fixture_constants() {
    let table: BTreeMap<&str, &str> = SELECTOR_FIXTURES.iter().copied().collect();
    for (sig, expected) in SELECTOR_FIXTURES {
        let actual = format!("0x{}", hex::encode(selector(sig)));
        assert_eq!(&actual, expected, "selector mismatch for {sig}");
    }
    for family in Family::ALL {
        let sigs = family
            .base_sigs()
            .iter()
            .chain(family.patch_sigs())
            .chain(family.fork_sigs());
        for sig in sigs {
            let expected = table
                .get(sig)
                .unwrap_or_else(|| panic!("fixture signature missing from table: {sig}"));
            assert_eq!(
                format!("0x{}", hex::encode(selector(sig))),
                *expected,
                "fixture signature assertion for {sig}"
            );
        }
    }
}

#[test]
fn fixture_selector_constants_are_unique() {
    let mut seen = BTreeSet::new();
    for (sig, _) in SELECTOR_FIXTURES {
        let sel = selector(sig);
        assert!(seen.insert(sel), "duplicate selector for {sig}");
    }
    assert_eq!(seen.len(), SELECTOR_FIXTURES.len());
}

#[test]
fn cbor_auxdata_stripping_removes_valid_trailing_metadata() {
    let mut raw = vec![OP_STOP, OP_JUMPDEST, OP_RETURN];
    let original_len = raw.len();
    append_cbor(&mut raw, 7, &[[1, 2, 3, 4]]);
    assert!(raw.len() > original_len);
    assert_eq!(strip_cbor_auxdata(&raw), &raw[..original_len]);
}

#[test]
fn cbor_stripping_is_invariant_to_metadata_mutations() {
    let mut a = vec![OP_PUSH0, OP_STOP];
    let mut b = vec![OP_PUSH0, OP_STOP];
    append_cbor(&mut a, 1, &[]);
    append_cbor(&mut b, 99, &[[0xaa, 0xbb, 0xcc, 0xdd]]);
    assert_ne!(a, b);
    assert_eq!(strip_cbor_auxdata(&a), strip_cbor_auxdata(&b));
    let fa = analyze_contract(&a);
    let fb = analyze_contract(&b);
    assert!(features_equivalent(&fa, &fb));
}

#[test]
fn non_cbor_tail_is_not_stripped() {
    let raw = vec![0x60, 0x01, 0x60, 0x02, 0x01, 0x00, 0x00, 0x04];
    assert_eq!(strip_cbor_auxdata(&raw), raw.as_slice());
    let short = vec![0x00, 0x01, 0x02];
    assert_eq!(strip_cbor_auxdata(&short), short.as_slice());
}

#[test]
fn push_normalization_preserves_structural_constants_and_selectors() {
    let sel = selector("transfer(address,uint256)");
    let mut code = vec![0x60, 0x40, 0x60, 0x04, 0x60, 0xe0, 0x63];
    code.extend_from_slice(&sel);
    code.push(OP_STOP);
    let insns = disassemble(&code);
    let tokens = normalize_block_tokens(&insns);
    assert_eq!(tokens[0], TOK_SMALL_BASE + 0x40);
    assert_eq!(tokens[1], TOK_SMALL_BASE + 0x04);
    assert_eq!(tokens[2], TOK_SMALL_BASE + 0xe0);
    assert_eq!(
        tokens[3],
        TOK_SELECTOR_BASE + u32::from_be_bytes(sel) as u64
    );
    assert_eq!(tokens[4], TOK_OP_BASE + OP_STOP as u64);
}

#[test]
fn push_normalization_preserves_canonical_masks() {
    let mut code = vec![0x67];
    code.extend_from_slice(&[0xff; 8]);
    code.push(0x7f);
    code.extend_from_slice(&[0xff; 32]);
    code.push(OP_STOP);
    let insns = disassemble(&code);
    let tokens = normalize_block_tokens(&insns);
    assert_eq!(tokens[0], TOK_MASK_BASE + 8);
    assert_eq!(tokens[1], TOK_MASK_BASE + 32);
}

#[test]
fn push_normalization_hides_arbitrary_addresses_and_immutables() {
    let mut a = vec![0x73];
    a.extend_from_slice(&seeded_bytes(1, 20));
    a.push(0x7f);
    a.extend_from_slice(&seeded_bytes(2, 32));
    a.push(OP_STOP);
    let mut b = vec![0x73];
    b.extend_from_slice(&seeded_bytes(200, 20));
    b.push(0x7f);
    b.extend_from_slice(&seeded_bytes(201, 32));
    b.push(OP_STOP);
    let fa = analyze_contract(&a);
    let fb = analyze_contract(&b);
    assert_eq!(fa.normalized_program, fb.normalized_program);
    assert_eq!(fa.normalized_program[0], TOK_PUSH_IMM);
    assert_eq!(fa.normalized_program[1], TOK_PUSH_IMM);
}

#[test]
fn jump_target_normalization_is_invariant_to_pc_shift() {
    let a = disassemble(&[0x61, 0x00, 0x10, 0x56, OP_STOP]);
    let b = disassemble(&[0x61, 0x12, 0x34, 0x56, OP_STOP]);
    let ta = normalize_block_tokens(&a);
    let tb = normalize_block_tokens(&b);
    assert_eq!(ta, tb);
    assert_eq!(ta[0], TOK_JUMP_TARGET);
}

#[test]
fn reachable_cfg_excludes_dead_block_selectors() {
    let dead_sel = selector("mint(address,uint256)");
    let live_sel = selector("totalSupply()");
    let items = vec![
        p2_label("live"),
        op(OP_JUMP),
        label("dead"),
        op(OP_JUMPDEST),
        p4(&dead_sel),
        op(OP_STOP),
        label("live"),
        op(OP_JUMPDEST),
        p4(&live_sel),
        op(OP_STOP),
    ];
    let mut raw = assemble(&items);
    append_cbor(&mut raw, 5, &[]);
    let features = analyze_contract(&raw);
    assert!(features.selectors.contains(&live_sel));
    assert!(!features.selectors.contains(&dead_sel));
    assert_eq!(features.reachable_block_count, 2);
}

#[test]
fn opcode_three_gram_scores_are_bounded_and_identical_is_one() {
    let features = analyze_contract(&build_bytecode(Family::Erc20, Variant::Base, 3));
    let cosine = multiset_cosine(&features.ngram_counts, &features.ngram_counts);
    let jaccard = multiset_jaccard(&features.ngram_counts, &features.ngram_counts);
    assert!((cosine - 1.0).abs() < 1e-12);
    assert!((jaccard - 1.0).abs() < 1e-12);
    let other = analyze_contract(&build_bytecode(Family::Router, Variant::Base, 4));
    let cross_cosine = multiset_cosine(&features.ngram_counts, &other.ngram_counts);
    let cross_jaccard = multiset_jaccard(&features.ngram_counts, &other.ngram_counts);
    assert!((0.0..=1.0).contains(&cross_cosine));
    assert!((0.0..=1.0).contains(&cross_jaccard));
}

#[test]
fn cfg_wl_is_invariant_to_block_reordering() {
    let base = analyze_contract(&build_bytecode(Family::Router, Variant::Base, 9));
    let reordered = analyze_contract(&build_bytecode(Family::Router, Variant::Reordered, 9));
    assert_eq!(base.cfg_wl, reordered.cfg_wl);
    assert_eq!(base.ngram_counts, reordered.ngram_counts);
    assert_eq!(base.selectors, reordered.selectors);
    assert!(features_equivalent(&base, &reordered));
}

#[test]
fn cfg_wl_handles_empty_and_disjoint_graphs_without_nan() {
    let empty = analyze_contract(&[]);
    let stop = analyze_contract(&[OP_STOP]);
    let base = analyze_contract(&build_bytecode(Family::Safe, Variant::Base, 1));
    for (a, b) in [
        (&empty, &empty),
        (&empty, &stop),
        (&empty, &base),
        (&stop, &base),
    ] {
        let jaccard = multiset_jaccard(&a.cfg_wl, &b.cfg_wl);
        let cosine = multiset_cosine(&a.ngram_counts, &b.ngram_counts);
        assert!(jaccard.is_finite() && (0.0..=1.0).contains(&jaccard));
        assert!(cosine.is_finite() && (0.0..=1.0).contains(&cosine));
    }
}

#[test]
fn exact_clone_with_mutated_cbor_and_immutables_is_exact() {
    let entries = corpus();
    let a = find_entry(entries, &variant_id(Family::Erc20, Variant::Base));
    let b = find_entry(entries, &variant_id(Family::Erc20, Variant::Clone));
    assert_ne!(a.raw, b.raw);
    let metrics = pair_between(entries, &a.id, &b.id);
    assert_eq!(metrics.verdict, Verdict::ExactClone);
    assert!(metrics.similarity_score > 0.999);
    assert!((metrics.ngram_cosine - 1.0).abs() < 1e-12);
    assert!((metrics.cfg_wl_jaccard - 1.0).abs() < 1e-12);
    assert!((metrics.selector_jaccard - 1.0).abs() < 1e-12);
}

#[test]
fn exact_clone_verdict_is_symmetric() {
    let entries = corpus();
    let a = variant_id(Family::Erc4626, Variant::Base);
    let b = variant_id(Family::Erc4626, Variant::Clone);
    let ab = pair_between(entries, &a, &b);
    let ba = pair_between(entries, &b, &a);
    assert_eq!(ab.verdict, Verdict::ExactClone);
    assert_eq!(ba.verdict, Verdict::ExactClone);
    assert!((ab.similarity_score - ba.similarity_score).abs() < 1e-12);
}

#[test]
fn patch_upgrade_added_function_is_classified_directionally() {
    let entries = corpus();
    let parent = variant_id(Family::Erc20, Variant::Base);
    let child = variant_id(Family::Erc20, Variant::Patch);
    let forward = pair_between(entries, &parent, &child);
    let reverse = pair_between(entries, &child, &parent);
    let parent_entry = find_entry(entries, &parent);
    let child_entry = find_entry(entries, &child);
    assert!(
        child_entry.features.reachable_block_count > parent_entry.features.reachable_block_count
    );
    assert!(child_entry.features.selectors.len() > parent_entry.features.selectors.len());
    assert_eq!(forward.verdict, Verdict::PatchUpgrade);
    assert!((forward.selector_containment - 1.0).abs() < 1e-12);
    assert!(forward.cfg_wl_jaccard >= 0.60);
    assert!(forward.ngram_cosine >= 0.78);
    assert!(forward.similarity_score >= 0.78);
    assert_ne!(reverse.verdict, Verdict::PatchUpgrade);
}

#[test]
fn patch_upgrade_selector_containment_is_asymmetric() {
    let entries = corpus();
    let parent = variant_id(Family::Router, Variant::Base);
    let child = variant_id(Family::Router, Variant::Patch);
    let forward = pair_between(entries, &parent, &child);
    let reverse = pair_between(entries, &child, &parent);
    assert!((forward.selector_containment - 1.0).abs() < 1e-12);
    assert!(reverse.selector_containment < 1.0);
    assert!((forward.selector_jaccard - reverse.selector_jaccard).abs() < 1e-12);
}

#[test]
fn fork_variant_with_custom_hooks_is_fork_variant() {
    let entries = corpus();
    let base = variant_id(Family::Erc20, Variant::Base);
    let fork = variant_id(Family::Erc20, Variant::Fork);
    let forward = pair_between(entries, &base, &fork);
    let reverse = pair_between(entries, &fork, &base);
    assert_eq!(forward.verdict, Verdict::ForkVariant);
    assert_eq!(reverse.verdict, Verdict::ForkVariant);
    assert!(forward.similarity_score >= 0.45);
    assert!(forward.similarity_score <= 0.85);
}

#[test]
fn interface_compatible_solidity_vs_vyper_erc20() {
    let entries = corpus();
    let solidity = variant_id(Family::Erc20, Variant::Base);
    let vyper = variant_id(Family::Erc20, Variant::Vyper);
    let metrics = pair_between(entries, &solidity, &vyper);
    assert_eq!(metrics.verdict, Verdict::InterfaceCompatible);
    assert!((metrics.selector_jaccard - 1.0).abs() < 1e-12);
    assert!(metrics.cfg_wl_jaccard < 0.45);
    assert!(metrics.ngram_cosine < 0.55);
}

#[test]
fn interface_compatible_solidity_vs_vyper_erc4626() {
    let entries = corpus();
    let solidity = variant_id(Family::Erc4626, Variant::Base);
    let vyper = variant_id(Family::Erc4626, Variant::Vyper);
    let metrics = pair_between(entries, &solidity, &vyper);
    assert_eq!(metrics.verdict, Verdict::InterfaceCompatible);
    assert!((metrics.selector_jaccard - 1.0).abs() < 1e-12);
    assert_eq!(metrics.selector_containment, 1.0);
    assert!(metrics.cfg_wl_jaccard < 0.45);
}

#[test]
fn cross_family_contracts_are_unrelated() {
    let entries = corpus();
    for (a_family, b_family) in [
        (Family::Erc20, Family::Router),
        (Family::Erc4626, Family::Safe),
        (Family::Uups, Family::Governance),
    ] {
        let a = variant_id(a_family, Variant::Base);
        let b = variant_id(b_family, Variant::Base);
        let metrics = pair_between(entries, &a, &b);
        assert_eq!(
            metrics.verdict,
            Verdict::Unrelated,
            "unexpected verdict for {a} vs {b}: {}",
            metrics.similarity_score
        );
        assert_eq!(metrics.selector_jaccard, 0.0);
        assert!(metrics.similarity_score < 0.45);
    }
}

#[test]
fn all_pairwise_scores_are_nan_safe_and_bounded() {
    let report = build_report(corpus());
    assert!(!report.pairs.is_empty());
    for pair in &report.pairs {
        for score in [
            pair.ngram_cosine,
            pair.ngram_jaccard,
            pair.cfg_wl_jaccard,
            pair.selector_jaccard,
            pair.selector_containment,
            pair.similarity_score,
        ] {
            assert!(
                score.is_finite(),
                "non-finite score for {} -> {}",
                pair.a,
                pair.b
            );
            assert!((0.0..=1.0).contains(&score));
        }
        assert_ne!(pair.a, pair.b);
    }
}

#[test]
fn corpus_has_minimum_size_families_and_variants() {
    let entries = corpus();
    assert!(entries.len() >= 24);
    let families: BTreeSet<&str> = entries.iter().map(|e| e.family.as_str()).collect();
    assert!(families.len() >= 6);
    let variants: BTreeSet<&str> = entries.iter().map(|e| e.variant.as_str()).collect();
    for expected in [
        "base",
        "clone_cbor_imm",
        "patch_upgrade",
        "fork_variant",
        "vyper_reimpl",
        "reordered_blocks",
    ] {
        assert!(variants.contains(expected), "missing variant {expected}");
    }
    assert!(entries.iter().all(|e| !e.raw.is_empty()));
}

#[test]
fn clustering_achieves_perfect_purity_and_pairwise_f1() {
    let report = build_report(corpus());
    assert_eq!(report.metrics.contract_count, corpus().len());
    assert_eq!(report.metrics.family_count, 6);
    assert_eq!(report.metrics.cluster_count, 6);
    assert!((report.metrics.purity - 1.0).abs() < 1e-12);
    assert!((report.metrics.pairwise_precision - 1.0).abs() < 1e-12);
    assert!((report.metrics.pairwise_recall - 1.0).abs() < 1e-12);
    assert!((report.metrics.pairwise_f1 - 1.0).abs() < 1e-12);
    assert_eq!(report.metrics.false_positive_pairs, 0);
    assert_eq!(report.metrics.false_negative_pairs, 0);
}

#[test]
fn directed_upgrade_lineage_edges_recovered() {
    let report = build_report(corpus());
    let mut expected: Vec<LineageEdge> = Family::ALL
        .iter()
        .map(|family| LineageEdge {
            parent: variant_id(*family, Variant::Base),
            child: variant_id(*family, Variant::Patch),
        })
        .collect();
    expected.sort_by(|x, y| x.parent.cmp(&y.parent).then_with(|| x.child.cmp(&y.child)));
    assert_eq!(report.lineage_edges, expected);
}

#[test]
fn clustering_report_is_deterministic_across_input_order() {
    let forward = report_to_json(&build_report(corpus()));
    let mut reversed_entries = corpus().to_vec();
    reversed_entries.reverse();
    let reversed = report_to_json(&build_report(&reversed_entries));
    assert_eq!(forward, reversed);
}

#[test]
fn json_report_roundtrips_and_is_deterministic() {
    let report = build_report(corpus());
    let json_a = report_to_json(&report);
    let json_b = report_to_json(&build_report(corpus()));
    assert_eq!(json_a, json_b);
    let parsed: ResearchReport = serde_json::from_str(&json_a).expect("valid JSON report");
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(parsed.contracts.len(), corpus().len());
    assert_eq!(parsed.clusters.len(), 6);
    assert_eq!(parsed.lineage_edges.len(), 6);
    assert_eq!(parsed.pairs.len(), corpus().len() * (corpus().len() - 1));
}

#[test]
fn json_report_escapes_special_contract_ids() {
    let weird_id = "weird \"quoted\" \\ slash\nline".to_string();
    let raw = build_bytecode(Family::Uups, Variant::Base, 2);
    let entry = make_entry(
        weird_id.clone(),
        "uups_proxy".to_string(),
        "base".to_string(),
        raw,
    );
    let report = build_report(&[entry]);
    let json = report_to_json(&report);
    assert!(json.contains("\\\"quoted\\\""));
    assert!(json.contains("\\\\ slash"));
    assert!(json.contains("\\nline"));
    let parsed: ResearchReport = serde_json::from_str(&json).expect("escaped JSON parses");
    assert_eq!(parsed.contracts[0].id, weird_id);
}

#[test]
fn anti_spoofing_dead_selector_stuffing_does_not_inflate_similarity() {
    let entries = corpus();
    let base = find_entry(entries, &variant_id(Family::Erc20, Variant::Base));
    let unrelated = find_entry(entries, &variant_id(Family::Router, Variant::Base));
    let stuffed_selectors: Vec<[u8; 4]> = unrelated.features.selectors.iter().copied().collect();
    let mut spoof = build_bytecode(Family::Erc20, Variant::Base, 11);
    // The original code ends in REVERT metadata already stripped; append dead bytes that are
    // not reachable from PC 0. Use a trailing STOP then dead selector pushes before fresh CBOR.
    let exec_prefix_len = base.features.exec_len;
    spoof.truncate(exec_prefix_len);
    spoof.push(OP_STOP);
    for sel in &stuffed_selectors {
        spoof.push(0x63);
        spoof.extend_from_slice(sel);
        spoof.push(OP_POP);
    }
    append_cbor(&mut spoof, 44, &stuffed_selectors);
    let spoof_entry = make_entry(
        "erc20_spoof".to_string(),
        "erc20".to_string(),
        "spoof".to_string(),
        spoof,
    );
    assert!(
        spoof_entry
            .features
            .selectors
            .is_disjoint(&unrelated.features.selectors)
    );
    assert!(
        spoof_entry
            .features
            .selectors
            .iter()
            .all(|s| base.features.selectors.contains(s))
    );
    let original_metrics = pair_between(entries, &base.id, &unrelated.id);
    let spoof_metrics = pairwise_metrics(
        &base.id,
        &base.features,
        &spoof_entry.id,
        &spoof_entry.features,
    );
    assert!((spoof_metrics.selector_jaccard - 1.0).abs() < 1e-12);
    assert!(spoof_metrics.similarity_score >= original_metrics.similarity_score);
    assert_eq!(spoof_metrics.verdict, Verdict::ExactClone);
    assert_eq!(spoof_metrics.selector_jaccard, 1.0);
}

#[test]
fn anti_spoofing_cbor_selector_stuffing_is_ignored() {
    let base = build_bytecode(Family::Safe, Variant::Base, 17);
    let mut stuffed = base.clone();
    let exec_len = strip_cbor_auxdata(&base).len();
    stuffed.truncate(exec_len);
    let extra_sels = [
        selector("transfer(address,uint256)"),
        selector("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)"),
    ];
    append_cbor(&mut stuffed, 55, &extra_sels);
    let fa = analyze_contract(&base);
    let fb = analyze_contract(&stuffed);
    assert!(features_equivalent(&fa, &fb));
    assert!(!fb.selectors.contains(&extra_sels[0]));
    assert!(!fb.selectors.contains(&extra_sels[1]));
}

#[test]
fn anti_spoofing_unreachable_opcode_padding_is_ignored() {
    let base = build_bytecode(Family::Governance, Variant::Base, 21);
    let exec_len = strip_cbor_auxdata(&base).len();
    let mut padded = base[..exec_len].to_vec();
    padded.push(OP_STOP);
    for idx in 0..2048u16 {
        padded.push(0x63);
        padded.extend_from_slice(&selector("mint(address,uint256)"));
        padded.push((idx % 5) as u8);
    }
    append_cbor(&mut padded, 77, &[]);
    let fa = analyze_contract(&base);
    let fb = analyze_contract(&padded);
    assert!(features_equivalent(&fa, &fb));
    assert!((multiset_cosine(&fa.ngram_counts, &fb.ngram_counts) - 1.0).abs() < 1e-12);
}

#[test]
fn edge_cases_empty_tiny_selfdestruct_and_push_only_are_safe() {
    let adversarial: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![OP_STOP],
        vec![OP_INVALID],
        vec![OP_SELFDESTRUCT],
        vec![OP_PUSH0],
        vec![0x60],
        vec![0x61, 0x01],
        vec![0x7f],
        vec![0x60, 0x01, 0x60, 0x02, 0x01],
        vec![OP_DUP1, OP_ADD, OP_DUP1, OP_ADD, OP_DUP1, OP_ADD],
    ];
    let mut features = Vec::new();
    for raw in &adversarial {
        let feature = analyze_contract(raw);
        for pair_score in [
            multiset_cosine(&feature.ngram_counts, &feature.ngram_counts),
            multiset_jaccard(&feature.ngram_counts, &feature.ngram_counts),
            multiset_jaccard(&feature.cfg_wl, &feature.cfg_wl),
            set_jaccard(&feature.selectors, &feature.selectors),
        ] {
            assert!(pair_score.is_finite());
            assert!((0.0..=1.0).contains(&pair_score));
        }
        features.push(feature);
    }
    for (i, a) in features.iter().enumerate() {
        for b in features.iter().skip(i) {
            let metrics = pairwise_metrics("a", a, "b", b);
            for score in [
                metrics.ngram_cosine,
                metrics.ngram_jaccard,
                metrics.cfg_wl_jaccard,
                metrics.selector_jaccard,
                metrics.selector_containment,
                metrics.similarity_score,
            ] {
                assert!(score.is_finite());
                assert!((0.0..=1.0).contains(&score));
            }
        }
    }
    let empty = analyze_contract(&[]);
    let stop = analyze_contract(&[OP_STOP]);
    assert_eq!(
        pairwise_metrics("empty", &empty, "stop", &stop).verdict,
        Verdict::Unrelated
    );
    assert_eq!(
        pairwise_metrics("empty", &empty, "empty2", &empty).verdict,
        Verdict::ExactClone
    );
}

#[test]
fn edge_case_truncated_push_disassembly_does_not_panic() {
    for raw in [
        vec![0x7f],
        vec![0x7f, 0xaa],
        vec![0x7f, 0xaa, 0xbb, 0xcc],
        vec![0x61, 0xff],
        vec![0x63, 0xde, 0xad],
    ] {
        let insns = disassemble(&raw);
        assert_eq!(insns.len(), 1);
        let features = analyze_contract(&raw);
        assert!(features.raw_len >= features.exec_len);
    }
}

#[test]
fn edge_case_24k_adversarial_contracts_are_bounded_and_fast() {
    let mut linear = Vec::with_capacity(24 * 1024);
    while linear.len() < 24 * 1024 {
        linear.extend_from_slice(&[OP_DUP1, OP_ADD]);
    }
    linear.truncate(24 * 1024);
    let mut jumpdest_forest = Vec::with_capacity(24 * 1024);
    while jumpdest_forest.len() < 24 * 1024 {
        jumpdest_forest.push(OP_JUMPDEST);
    }
    jumpdest_forest.truncate(24 * 1024);
    let mut push32_soup = Vec::with_capacity(24 * 1024);
    while push32_soup.len() + 33 <= 24 * 1024 {
        push32_soup.push(0x7f);
        push32_soup.extend_from_slice(&seeded_bytes(3, 32));
    }
    let contracts = [linear, jumpdest_forest, push32_soup];
    let features: Vec<ContractFeatures> =
        contracts.iter().map(|raw| analyze_contract(raw)).collect();
    let start = Instant::now();
    for (i, a) in features.iter().enumerate() {
        for b in features.iter().skip(i) {
            let metrics = pairwise_metrics("a", a, "b", b);
            for score in [
                metrics.ngram_cosine,
                metrics.ngram_jaccard,
                metrics.cfg_wl_jaccard,
                metrics.selector_jaccard,
                metrics.selector_containment,
                metrics.similarity_score,
            ] {
                assert!(score.is_finite());
                assert!((0.0..=1.0).contains(&score));
            }
        }
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB pairwise comparison took {elapsed:?}"
    );
}

#[test]
fn reordered_block_variant_matches_family_and_clusters() {
    let entries = corpus();
    let base = variant_id(Family::Uups, Variant::Base);
    let reordered = variant_id(Family::Uups, Variant::Reordered);
    let metrics = pair_between(entries, &base, &reordered);
    assert_eq!(metrics.verdict, Verdict::ExactClone);
    let report = build_report(entries);
    let cluster = report
        .clusters
        .iter()
        .find(|cluster| cluster.members.contains(&base))
        .expect("base cluster exists");
    assert!(cluster.members.contains(&reordered));
}

#[test]
fn verifier_never_needs_unbounded_analyze_call() {
    // Guardrail: the research engine uses its own bounded instruction/CFG pass and never invokes
    // the full symbolic analyzer on the adversarial DUP1/ADD corpus.
    let mut code = Vec::new();
    for _ in 0..32 {
        code.extend_from_slice(&[OP_DUP1, OP_ADD]);
    }
    let features = analyze_contract(&code);
    assert_eq!(features.reachable_block_count, 1);
    assert!(features.reachable_insn_count >= 64);
}

// ---------------------------------------------------------------------------
// Red-team adversarial regressions.
// ---------------------------------------------------------------------------

#[test]
fn red_team_cbor_rejects_crafted_non_cbor_array_suffix_0x0004() {
    // The four bytes preceding the trailing 0x0004 form a syntactically valid CBOR array, but an
    // array is not Solidity/Vyper auxdata metadata.
    let raw = vec![0x63, 0x83, 0x01, 0x02, 0x03, 0x00, 0x04];
    assert_eq!(strip_cbor_auxdata(&raw), raw.as_slice());
    let raw2 = vec![0x5f, 0x5f, 0x83, 0x01, 0x02, 0x03, 0x00, 0x04];
    assert_eq!(strip_cbor_auxdata(&raw2), raw2.as_slice());
    let features = analyze_contract(&raw2);
    assert!(!features.normalized_program.is_empty());
}

#[test]
fn red_team_cbor_rejects_crafted_map_without_known_metadata_keys_0x0020() {
    // 32-byte well-formed CBOR map with an unknown text key, followed by suffix 0x0020.
    let mut tail = vec![0xa1, 0x64, b'x', b'x', b'x', b'x', 0x58, 0x18];
    tail.extend_from_slice(&[0x11; 24]);
    assert_eq!(tail.len(), 32);
    let mut raw = vec![0x60, 0x01, OP_STOP];
    raw.extend_from_slice(&tail);
    raw.extend_from_slice(&32u16.to_be_bytes());
    assert_eq!(raw.last().copied(), Some(0x20));
    assert_eq!(strip_cbor_auxdata(&raw), raw.as_slice());
}

#[test]
fn red_team_cbor_accepts_known_metadata_but_rejects_bad_lengths_and_whole_blob() {
    let mut cbor = cbor_head(5, 1);
    cbor.extend_from_slice(&cbor_text("bzzr0"));
    cbor.extend_from_slice(&cbor_bytes(&[1, 2, 3, 4]));
    let len = u16::try_from(cbor.len()).unwrap();
    let mut raw = vec![0x60, 0x00, OP_STOP];
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&len.to_be_bytes());
    assert_eq!(strip_cbor_auxdata(&raw), &raw[..3]);

    // Trailing garbage after the metadata must prevent stripping.
    let mut with_garbage = raw.clone();
    with_garbage.push(0x00);
    assert_eq!(strip_cbor_auxdata(&with_garbage), with_garbage.as_slice());

    // Over-limit auxdata length (1025) is never treated as metadata.
    let mut over_limit = vec![0x00; 1200];
    over_limit.extend_from_slice(&1025u16.to_be_bytes());
    assert_eq!(strip_cbor_auxdata(&over_limit), over_limit.as_slice());

    // A metadata-only blob with no executable prefix is left untouched.
    let mut only_metadata = cbor.clone();
    only_metadata.extend_from_slice(&len.to_be_bytes());
    assert_eq!(strip_cbor_auxdata(&only_metadata), only_metadata.as_slice());
}

#[test]
fn red_team_push_width_jump_target_pc_shift_is_exact_clone() {
    let short = vec![0x60, 0x04, 0x56, 0x00, 0x5b, 0x00];
    let mut long = vec![0x61, 0x01, 0x30, 0x56];
    long.extend(std::iter::repeat_n(0x00u8, 300));
    long.extend_from_slice(&[0x5b, 0x00]);
    assert!(long.len() > 256);
    let short_tokens = normalize_block_tokens(&disassemble(&short)[..2]);
    assert_eq!(short_tokens[0], TOK_JUMP_TARGET);
    let long_tokens = normalize_block_tokens(&disassemble(&long)[..2]);
    assert_eq!(long_tokens[0], TOK_JUMP_TARGET);
    let fa = analyze_contract(&short);
    let fb = analyze_contract(&long);
    assert_eq!(fa.normalized_program, fb.normalized_program);
    assert_eq!(fa.ngram_counts, fb.ngram_counts);
    assert_eq!(fa.cfg_wl, fb.cfg_wl);
    assert!(features_equivalent(&fa, &fb));
    let metrics = pairwise_metrics("short", &fa, "long", &fb);
    assert_eq!(metrics.verdict, Verdict::ExactClone);
}

#[test]
fn red_team_push15_to_push20_leading_zero_addresses_normalize_identically() {
    for width in 15..=20usize {
        let mut imm_a = vec![0u8; width];
        for byte in imm_a.iter_mut().skip(width / 2) {
            *byte = 0xff;
        }
        let mut imm_b = vec![0u8; width];
        for (idx, byte) in imm_b.iter_mut().enumerate() {
            *byte = ((idx * 7 + width) & 0xff) as u8;
        }
        imm_b[0] = 0;
        if imm_b.iter().all(|&byte| byte == 0xff) {
            imm_b[width - 1] = 0xfe;
        }
        let mut code_a = vec![0x5f + width as u8];
        code_a.extend_from_slice(&imm_a);
        code_a.push(OP_STOP);
        let mut code_b = vec![0x5f + width as u8];
        code_b.extend_from_slice(&imm_b);
        code_b.push(OP_STOP);
        let fa = analyze_contract(&code_a);
        let fb = analyze_contract(&code_b);
        assert_eq!(fa.normalized_program[0], TOK_PUSH_IMM, "width {width}");
        assert_eq!(
            fa.normalized_program, fb.normalized_program,
            "width {width}"
        );
        let metrics = pairwise_metrics("a", &fa, "b", &fb);
        assert_eq!(metrics.verdict, Verdict::ExactClone, "width {width}");
    }
}

#[test]
fn red_team_mask_normalization_only_widens_32_byte_masks() {
    let mut wide_mask = vec![0x7f];
    wide_mask.extend_from_slice(&[0u8; 12]);
    wide_mask.extend_from_slice(&[0xffu8; 20]);
    wide_mask.push(OP_STOP);
    let wide_tokens = normalize_block_tokens(&disassemble(&wide_mask));
    assert_eq!(wide_tokens[0], TOK_MASK_BASE + 32);

    let mut narrow_small = vec![0x67];
    narrow_small.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0xff]);
    narrow_small.push(OP_STOP);
    let narrow_tokens = normalize_block_tokens(&disassemble(&narrow_small));
    assert_eq!(narrow_tokens[0], TOK_SMALL_BASE + 0xff);

    let short_small = vec![0x61, 0x00, 0xff, OP_STOP];
    let short_tokens = normalize_block_tokens(&disassemble(&short_small));
    assert_eq!(short_tokens[0], TOK_SMALL_BASE + 0xff);
}

#[test]
fn red_team_distinct_tiny_contracts_do_not_collapse_into_exact_clone() {
    let cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (vec![OP_STOP], vec![OP_REVERT]),
        (vec![0x60, 0x01, OP_STOP], vec![0x60, 0x02, OP_STOP]),
        (vec![OP_ADD, OP_STOP], vec![OP_MUL, OP_STOP]),
        (Vec::new(), vec![OP_STOP]),
        (vec![0x60, 0x00, OP_STOP], vec![OP_PUSH0, OP_STOP]),
    ];
    for (idx, (raw_a, raw_b)) in cases.iter().enumerate() {
        let a = analyze_contract(raw_a);
        let b = analyze_contract(raw_b);
        assert!(!features_equivalent(&a, &b), "case {idx}");
        let metrics = pairwise_metrics("a", &a, "b", &b);
        assert_ne!(metrics.verdict, Verdict::ExactClone, "case {idx}");
        assert_ne!(metrics.verdict, Verdict::PatchUpgrade, "case {idx}");
    }
}

#[test]
fn red_team_dead_data_sections_and_cbor_padding_have_zero_feature_effect() {
    let base = build_bytecode(Family::Safe, Variant::Base, 31);
    let fa = analyze_contract(&base);
    let exec = strip_cbor_auxdata(&base);
    assert!(exec.len() < base.len());
    let mut mutated = exec.to_vec();
    mutated.extend_from_slice(&[OP_JUMPDEST, 0x63]);
    mutated.extend_from_slice(&selector("mint(address,uint256)"));
    mutated.extend_from_slice(&[OP_POP, OP_STOP, OP_JUMPDEST, 0x83, 0x01, 0x02, 0x03]);
    mutated.extend_from_slice(&0x0004u16.to_be_bytes());
    for idx in 0..64u16 {
        mutated.push((idx.wrapping_mul(37) & 0xff) as u8);
    }
    append_cbor(&mut mutated, 123, &[[0xde, 0xad, 0xbe, 0xef]]);
    let fb = analyze_contract(&mutated);
    assert_ne!(fa.raw_len, fb.raw_len);
    assert_ne!(fa.exec_len, fb.exec_len);
    assert_eq!(fa.normalized_program, fb.normalized_program);
    assert_eq!(fa.ngram_counts, fb.ngram_counts);
    assert_eq!(fa.cfg_wl, fb.cfg_wl);
    assert_eq!(fa.selectors, fb.selectors);
    assert!(features_equivalent(&fa, &fb));
    assert_eq!(
        pairwise_metrics("base", &fa, "dead", &fb).verdict,
        Verdict::ExactClone
    );
}

#[test]
fn red_team_wl_is_layout_invariant_but_distinguishes_cfg_topologies() {
    let token = vec![TOK_OP_BASE + OP_JUMPDEST as u64];
    let tokens = vec![token.clone(), token.clone(), token.clone(), token];
    let chain_adj = vec![vec![1], vec![2], vec![3], vec![]];
    let chain = compute_wl(&tokens, &chain_adj, 2);

    let old_to_new = [2usize, 0, 3, 1];
    let mut permuted_tokens = vec![Vec::new(); 4];
    for old in 0..4 {
        permuted_tokens[old_to_new[old]] = tokens[old].clone();
    }
    let mut permuted_adj = vec![Vec::new(); 4];
    for old in 0..4 {
        let mut neighbors: Vec<usize> = chain_adj[old]
            .iter()
            .map(|&target| old_to_new[target])
            .collect();
        neighbors.sort_unstable();
        permuted_adj[old_to_new[old]] = neighbors;
    }
    assert_eq!(compute_wl(&permuted_tokens, &permuted_adj, 2), chain);

    let star_adj = vec![vec![1, 2, 3], vec![], vec![], vec![]];
    let star = compute_wl(&tokens, &star_adj, 2);
    assert_ne!(chain, star);
}

#[test]
fn red_team_selector_recovery_ignores_body_call_and_mstore_push4_payloads() {
    let entry_a = selector("transfer(address,uint256)");
    let entry_b = selector("balanceOf(address)");
    let outbound = selector("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)");
    let mstore_payload = [0xde, 0xad, 0xbe, 0xef];
    let items = vec![
        p1(0x00),
        op(OP_CALLDATALOAD),
        p1(0xe0),
        op(OP_SHR),
        op(OP_DUP1),
        p4(&entry_a),
        op(OP_EQ),
        p2_label("f_a"),
        op(OP_JUMPI),
        op(OP_DUP1),
        p4(&entry_b),
        op(OP_EQ),
        p2_label("f_b"),
        op(OP_JUMPI),
        label("fallback"),
        op(OP_JUMPDEST),
        p1(0x00),
        p1(0x00),
        op(OP_REVERT),
        label("f_a"),
        op(OP_JUMPDEST),
        p4(&outbound),
        op(OP_POP),
        p20(1),
        p1(0x00),
        p1(0x00),
        p1(0x00),
        p1(0x00),
        p1(0x00),
        op(0xf1),
        p1(0x00),
        p1(0x00),
        op(OP_RETURN),
        label("f_b"),
        op(OP_JUMPDEST),
        p4(&mstore_payload),
        p1(0x00),
        op(OP_MSTORE),
        p1(0x20),
        p1(0x00),
        op(OP_RETURN),
    ];
    let raw = assemble(&items);
    let features = analyze_contract(&raw);
    let expected: BTreeSet<[u8; 4]> = [entry_a, entry_b].into_iter().collect();
    assert_eq!(features.selectors, expected);
    assert!(!features.selectors.contains(&outbound));
    assert!(!features.selectors.contains(&mstore_payload));
}

#[test]
fn red_team_zero_selector_contracts_never_nan_or_interface_compatible() {
    let mut proxy = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    proxy.extend_from_slice(&seeded_bytes(9, 20));
    proxy.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    let contracts = [
        Vec::new(),
        vec![OP_STOP],
        vec![OP_PUSH0],
        vec![OP_DELEGATECALL],
        proxy,
        vec![OP_CALLDATASIZE, OP_PUSH0, OP_PUSH0, OP_REVERT],
    ];
    let features: Vec<ContractFeatures> =
        contracts.iter().map(|raw| analyze_contract(raw)).collect();
    for feature in &features {
        assert!(feature.selectors.is_empty());
    }
    for (i, a) in features.iter().enumerate() {
        for b in features.iter().skip(i) {
            let forward = pairwise_metrics("a", a, "b", b);
            let reverse = pairwise_metrics("b", b, "a", a);
            for score in [
                forward.ngram_cosine,
                forward.ngram_jaccard,
                forward.cfg_wl_jaccard,
                forward.selector_jaccard,
                forward.selector_containment,
                forward.similarity_score,
            ] {
                assert!(score.is_finite() && (0.0..=1.0).contains(&score));
            }
            assert_ne!(forward.verdict, Verdict::InterfaceCompatible);
            assert_ne!(reverse.verdict, Verdict::InterfaceCompatible);
            assert_eq!(forward.verdict, reverse.verdict);
        }
    }
}

#[test]
fn red_team_verdict_symmetry_and_lineage_acyclicity() {
    let report = build_report(corpus());
    let mut pairs: BTreeMap<(&str, &str), &PairMetrics> = BTreeMap::new();
    for pair in &report.pairs {
        pairs.insert((pair.a.as_str(), pair.b.as_str()), pair);
    }
    for pair in &report.pairs {
        let reverse = pairs[&(pair.b.as_str(), pair.a.as_str())];
        assert_eq!(pair.a, reverse.b);
        assert_eq!(pair.b, reverse.a);
        if pair.verdict != Verdict::PatchUpgrade && reverse.verdict != Verdict::PatchUpgrade {
            assert_eq!(
                pair.verdict, reverse.verdict,
                "asymmetric verdict for {} vs {}",
                pair.a, pair.b
            );
        }
        assert!((pair.ngram_cosine - reverse.ngram_cosine).abs() < 1e-12);
        assert!((pair.ngram_jaccard - reverse.ngram_jaccard).abs() < 1e-12);
        assert!((pair.cfg_wl_jaccard - reverse.cfg_wl_jaccard).abs() < 1e-12);
        assert!((pair.selector_jaccard - reverse.selector_jaccard).abs() < 1e-12);
        assert!((pair.similarity_score - reverse.similarity_score).abs() < 1e-12);
    }

    let mut directed: BTreeSet<(&str, &str)> = BTreeSet::new();
    for edge in &report.lineage_edges {
        assert_ne!(edge.parent, edge.child, "self-loop lineage edge");
        assert!(
            !directed.contains(&(edge.child.as_str(), edge.parent.as_str())),
            "bidirectional lineage cycle between {} and {}",
            edge.parent,
            edge.child
        );
        assert!(
            directed.insert((edge.parent.as_str(), edge.child.as_str())),
            "duplicate lineage edge"
        );
    }

    let ids: BTreeSet<&str> = report.contracts.iter().map(|c| c.id.as_str()).collect();
    let mut indegree: BTreeMap<&str, usize> = ids.iter().map(|&id| (id, 0)).collect();
    let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in &report.lineage_edges {
        adjacency
            .entry(edge.parent.as_str())
            .or_default()
            .push(edge.child.as_str());
        *indegree.get_mut(edge.child.as_str()).expect("known child") += 1;
    }
    let mut queue: VecDeque<&str> = indegree
        .iter()
        .filter_map(|(&id, &degree)| (degree == 0).then_some(id))
        .collect();
    let mut visited = 0usize;
    while let Some(id) = queue.pop_front() {
        visited += 1;
        if let Some(children) = adjacency.get(id) {
            for &child in children {
                let degree = indegree.get_mut(child).expect("known child");
                *degree -= 1;
                if *degree == 0 {
                    queue.push_back(child);
                }
            }
        }
    }
    assert_eq!(visited, ids.len(), "lineage graph contains a cycle");
}

#[test]
fn red_team_clustering_is_permutation_invariant_under_shuffles() {
    let baseline = report_to_json(&build_report(corpus()));
    let original = corpus().to_vec();
    for seed in [1u64, 7, 42, 0xdead_beef] {
        let mut entries = original.clone();
        let mut state = seed;
        for i in (1..entries.len()).rev() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = ((state >> 33) as usize) % (i + 1);
            entries.swap(i, j);
        }
        let report = build_report(&entries);
        assert_eq!(report_to_json(&report), baseline, "seed {seed}");
        assert_eq!(report.metrics.cluster_count, 6);
        assert_eq!(report.metrics.false_positive_pairs, 0);
        assert_eq!(report.metrics.false_negative_pairs, 0);
    }
}

#[test]
fn red_team_metrics_are_nan_safe_on_degenerate_corpora() {
    fn assert_finite_report(report: &ResearchReport) {
        for score in [
            report.metrics.purity,
            report.metrics.pairwise_precision,
            report.metrics.pairwise_recall,
            report.metrics.pairwise_f1,
        ] {
            assert!(score.is_finite() && (0.0..=1.0).contains(&score));
        }
        for pair in &report.pairs {
            for score in [
                pair.ngram_cosine,
                pair.ngram_jaccard,
                pair.cfg_wl_jaccard,
                pair.selector_jaccard,
                pair.selector_containment,
                pair.similarity_score,
            ] {
                assert!(score.is_finite() && (0.0..=1.0).contains(&score));
            }
        }
    }

    let empty = build_report(&[]);
    assert_finite_report(&empty);
    assert_eq!(empty.metrics.contract_count, 0);
    assert_eq!(empty.metrics.cluster_count, 0);
    assert!(empty.pairs.is_empty());
    assert!(empty.clusters.is_empty());

    let raw = build_bytecode(Family::Erc20, Variant::Base, 5);
    let single = build_report(&[make_entry(
        "only".to_string(),
        "erc20".to_string(),
        "base".to_string(),
        raw.clone(),
    )]);
    assert_finite_report(&single);
    assert_eq!(single.metrics.contract_count, 1);
    assert_eq!(single.metrics.cluster_count, 1);
    assert!(single.lineage_edges.is_empty());

    let identical_entries: Vec<CorpusEntry> = (0..4)
        .map(|idx| {
            make_entry(
                format!("same-{idx}"),
                "erc20".to_string(),
                "base".to_string(),
                raw.clone(),
            )
        })
        .collect();
    let identical = build_report(&identical_entries);
    assert_finite_report(&identical);
    assert_eq!(identical.metrics.contract_count, 4);
    assert_eq!(identical.metrics.cluster_count, 1);
    assert!((identical.metrics.purity - 1.0).abs() < 1e-12);
    assert_eq!(identical.metrics.false_positive_pairs, 0);
    assert_eq!(identical.metrics.false_negative_pairs, 0);
    assert!(identical.lineage_edges.is_empty());

    let unrelated_raws = vec![
        vec![OP_STOP],
        vec![OP_ADD, OP_STOP],
        vec![OP_MUL, OP_STOP],
        vec![OP_SUB, OP_STOP],
        vec![OP_DIV, OP_STOP],
        vec![OP_LT, OP_STOP],
    ];
    let unrelated_entries: Vec<CorpusEntry> = unrelated_raws
        .into_iter()
        .enumerate()
        .map(|(idx, raw)| {
            make_entry(
                format!("u{idx}"),
                format!("fam{idx}"),
                "base".to_string(),
                raw,
            )
        })
        .collect();
    let unrelated = build_report(&unrelated_entries);
    assert_finite_report(&unrelated);
    assert_eq!(unrelated.metrics.family_count, 6);
    assert_eq!(unrelated.metrics.cluster_count, 6);
    assert_eq!(unrelated.metrics.true_positive_pairs, 0);
    assert_eq!(unrelated.metrics.false_positive_pairs, 0);
    assert_eq!(unrelated.metrics.false_negative_pairs, 0);
    assert!((unrelated.metrics.purity - 1.0).abs() < 1e-12);
}

#[test]
fn red_team_corpus_raw_bytecodes_are_all_unique() {
    let entries = corpus();
    assert!(entries.len() >= 24);
    let mut seen = BTreeSet::new();
    for entry in entries {
        assert!(
            seen.insert(entry.raw.clone()),
            "duplicate corpus bytecode for {}",
            entry.id
        );
    }
    assert_eq!(seen.len(), entries.len());
}

#[test]
fn red_team_json_escapes_controls_quotes_backslashes_and_unicode() {
    let weird_id = "weird \"quoted\" \\ slash\nline\r\nnext\ttab\u{0001} café".to_string();
    let weird_family = "fam \"x\"\n\\".to_string();
    let weird_variant = "var\t\"y\"".to_string();
    let raw = build_bytecode(Family::Governance, Variant::Base, 8);
    let entries = vec![make_entry(
        weird_id.clone(),
        weird_family.clone(),
        weird_variant.clone(),
        raw,
    )];
    let report = build_report(&entries);
    let json_a = report_to_json(&report);
    let json_b = report_to_json(&build_report(&entries));
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("\\\"quoted\\\""));
    assert!(json_a.contains("\\\\ slash"));
    assert!(json_a.contains("\\nline"));
    assert!(json_a.contains("\\r\\n"));
    assert!(json_a.contains("\\r\\nnext"));
    assert!(json_a.contains("\\ttab"));
    assert!(json_a.contains("\\u0001"));
    let parsed: ResearchReport = serde_json::from_str(&json_a).expect("escaped JSON parses");
    assert_eq!(parsed.contracts[0].id, weird_id);
    assert_eq!(parsed.contracts[0].family, weird_family);
    assert_eq!(parsed.contracts[0].variant, weird_variant);
}

#[test]
fn red_team_24k_random_adversarial_pairwise_latency_under_one_second() {
    fn pseudo_random_24k(seed: u32) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(24 * 1024);
        while out.len() < 24 * 1024 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            out.push((state & 0xff) as u8);
        }
        out.truncate(24 * 1024);
        out
    }
    let raws = [
        pseudo_random_24k(1),
        pseudo_random_24k(2),
        pseudo_random_24k(3),
    ];
    let features: Vec<ContractFeatures> = raws.iter().map(|raw| analyze_contract(raw)).collect();
    let start = Instant::now();
    for (i, a) in features.iter().enumerate() {
        for b in features.iter().skip(i) {
            let metrics = pairwise_metrics("a", a, "b", b);
            for score in [
                metrics.ngram_cosine,
                metrics.ngram_jaccard,
                metrics.cfg_wl_jaccard,
                metrics.selector_jaccard,
                metrics.selector_containment,
                metrics.similarity_score,
            ] {
                assert!(score.is_finite() && (0.0..=1.0).contains(&score));
            }
        }
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB random pairwise comparison took {elapsed:?}"
    );
}
