//! Standalone, deterministic, offline Stage-3 bytecode security analyzer research prototype
//! for extended NFT standards:
//! - ERC-5192 Minimal Soulbound NFTs
//! - ERC-4907 Rentable NFTs
//! - ERC-721C Programmable Transfer-Validator NFTs
//!
//! The analyzer is intentionally self-contained in this integration test file and performs
//! CFG reachability, bounded symbolic stack/dataflow exploration, and guard polarity /
//! dominance checks. Every selector, ERC-165 interface id and event topic0 used by the
//! analyzer is derived and asserted from a self-contained Keccak-256 implementation below.

use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::time::Instant;

// ---------------------------------------------------------------------------
// Keccak-256 (self-contained, verified against known vectors and evm_re)
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

#[allow(clippy::needless_range_loop)]
fn keccak_f1600(state: &mut [u64; 25]) {
    let mut c = [0u64; 5];
    let mut b = [0u64; 25];
    for round in 0..24 {
        // Theta
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        // Rho + Pi
        for x in 0..5 {
            for y in 0..5 {
                let src = x + 5 * y;
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = state[src].rotate_left(KECCAK_RHO[x][y]);
            }
        }
        // Chi
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                state[idx] = b[idx] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // Iota
        state[0] ^= KECCAK_RC[round];
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    if let Some(last) = padded.last_mut() {
        *last |= 0x80;
    }
    for chunk in padded.chunks_exact(RATE) {
        for (i, lane) in chunk.chunks_exact(8).enumerate() {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(lane);
            state[i] ^= u64::from_le_bytes(arr);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn topic0(sig: &str) -> [u8; 32] {
    keccak256(sig.as_bytes())
}

// All values below are asserted against keccak256(signature) in the unit tests.
const SEL_SUPPORTS_INTERFACE: [u8; 4] = [0x01, 0xff, 0xc9, 0xa7];
const SEL_LOCKED: [u8; 4] = [0xb4, 0x5a, 0x3c, 0x0e];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_SAFE_TRANSFER_FROM_3: [u8; 4] = [0x42, 0x84, 0x2e, 0x0e];
const SEL_SAFE_TRANSFER_FROM_4: [u8; 4] = [0xb8, 0x8d, 0x4f, 0xde];
const SEL_SET_USER: [u8; 4] = [0xe0, 0x30, 0x56, 0x5e];
const SEL_USER_OF: [u8; 4] = [0xc2, 0xf1, 0xf1, 0x4a];
const SEL_USER_EXPIRES: [u8; 4] = [0x8f, 0xc8, 0x8c, 0x48];
const SEL_GET_TRANSFER_VALIDATOR: [u8; 4] = [0x09, 0x81, 0x44, 0xd4];
const SEL_SET_TRANSFER_VALIDATOR: [u8; 4] = [0xa9, 0xfc, 0x66, 0x4e];
const SEL_VALIDATE_TRANSFER: [u8; 4] = [0xca, 0xee, 0x23, 0xea];
const SEL_APPLY_TRANSFER_POLICY: [u8; 4] = [0x91, 0x68, 0x33, 0x95];

const IFACE_IERC165: [u8; 4] = [0x01, 0xff, 0xc9, 0xa7];
const IFACE_ERC721: [u8; 4] = [0x80, 0xac, 0x58, 0xcd];
const IFACE_ERC5192: [u8; 4] = [0xb4, 0x5a, 0x3c, 0x0e];
const IFACE_ERC4907: [u8; 4] = [0xad, 0x09, 0x2b, 0x5c];

const TOPIC_LOCKED: [u8; 32] = [
    0x03, 0x2b, 0xc6, 0x6b, 0xe4, 0x3d, 0xbc, 0xcb, 0x74, 0x87, 0x78, 0x1d, 0x16, 0x8e, 0xb7, 0xbd,
    0xa2, 0x24, 0x62, 0x8a, 0x3b, 0x2c, 0x33, 0x88, 0xbd, 0xf6, 0x9b, 0x53, 0x2a, 0x3a, 0x16, 0x11,
];
const TOPIC_TRANSFER: [u8; 32] = [
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
    0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
];
const TOPIC_TRANSFER_VALIDATOR_UPDATED: [u8; 32] = [
    0xcc, 0x5d, 0xc0, 0x80, 0xff, 0x97, 0x7b, 0x3c, 0x3a, 0x21, 0x1f, 0xa6, 0x3a, 0xb7, 0x4f, 0x90,
    0xf6, 0x58, 0xf5, 0xba, 0x9d, 0x32, 0x36, 0xe9, 0x2c, 0x8f, 0x59, 0x57, 0x0f, 0x44, 0x2a, 0xac,
];
const TOPIC_UPDATE_USER: [u8; 32] = [
    0x4e, 0x06, 0xb4, 0xe7, 0x00, 0x0e, 0x65, 0x90, 0x94, 0x29, 0x9b, 0x35, 0x33, 0xb4, 0x7b, 0x6a,
    0xa8, 0xad, 0x04, 0x8e, 0x95, 0xe8, 0x72, 0xd2, 0x3d, 0x1f, 0x4e, 0xe5, 0x5a, 0xf8, 0x9c, 0xfe,
];

// ---------------------------------------------------------------------------
// 256-bit word helpers
// ---------------------------------------------------------------------------

type Word = [u8; 32];

fn word_zero() -> Word {
    [0u8; 32]
}

fn word_from_u64(v: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_from_be_slice(bytes: &[u8]) -> Word {
    let mut w = [0u8; 32];
    let len = bytes.len().min(32);
    w[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
    w
}

fn word_as_u64(w: &Word) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..32]);
    Some(u64::from_be_bytes(buf))
}

fn word_is_zero(w: &Word) -> bool {
    w.iter().all(|&b| b == 0)
}

fn word_cmp(a: &Word, b: &Word) -> std::cmp::Ordering {
    a.cmp(b)
}

fn word_shl(value: &Word, shift: u64) -> Word {
    if shift >= 256 {
        return [0u8; 32];
    }
    let s = shift as usize;
    let bytes = s / 8;
    let bits = s % 8;
    let mut whole = [0u8; 32];
    for (j, slot) in whole.iter_mut().enumerate() {
        if j + bytes < 32 {
            *slot = value[j + bytes];
        }
    }
    let mut out = [0u8; 32];
    for j in 0..32 {
        let mut b = whole[j] << bits;
        if bits > 0 && j + 1 < 32 {
            b |= whole[j + 1] >> (8 - bits);
        }
        out[j] = b;
    }
    out
}

fn word_shr(value: &Word, shift: u64) -> Word {
    if shift >= 256 {
        return [0u8; 32];
    }
    let s = shift as usize;
    let bytes = s / 8;
    let bits = s % 8;
    let mut whole = [0u8; 32];
    for (j, slot) in whole.iter_mut().enumerate() {
        if j >= bytes {
            *slot = value[j - bytes];
        }
    }
    let mut out = [0u8; 32];
    for j in 0..32 {
        let mut b = whole[j] >> bits;
        if bits > 0 && j > 0 {
            b |= whole[j - 1] << (8 - bits);
        }
        out[j] = b;
    }
    out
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

// ---------------------------------------------------------------------------
// Tiny EVM assembler with labels (PUSH2 targets)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Item {
    Op(u8),
    Push(Vec<u8>),
    Label(String),
    PushLabel(String),
}

#[derive(Clone, Debug, Default)]
struct Asm {
    items: Vec<Item>,
}

impl Asm {
    fn new() -> Self {
        Self { items: Vec::new() }
    }

    fn op(&mut self, byte: u8) -> &mut Self {
        self.items.push(Item::Op(byte));
        self
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.items.push(Item::Push(bytes.to_vec()));
        self
    }

    fn push_u8(&mut self, v: u8) -> &mut Self {
        self.push_bytes(&[v])
    }

    fn push_u16(&mut self, v: u16) -> &mut Self {
        self.push_bytes(&v.to_be_bytes())
    }

    fn push4(&mut self, sel: [u8; 4]) -> &mut Self {
        self.push_bytes(&sel)
    }

    fn push32(&mut self, word: Word) -> &mut Self {
        self.push_bytes(&word)
    }

    fn push0(&mut self) -> &mut Self {
        self.op(0x5f)
    }

    fn label(&mut self, name: &str) -> &mut Self {
        self.items.push(Item::Label(name.to_string()));
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.items.push(Item::PushLabel(name.to_string()));
        self
    }

    fn assemble(&self) -> Vec<u8> {
        let mut pc = 0usize;
        let mut labels: BTreeMap<String, u16> = BTreeMap::new();
        for item in &self.items {
            match item {
                Item::Op(_) => pc += 1,
                Item::Push(bytes) => pc += 1 + bytes.len(),
                Item::Label(name) => {
                    labels.insert(name.clone(), u16::try_from(pc).expect("label pc fits u16"));
                    pc += 1;
                }
                Item::PushLabel(_) => pc += 3,
            }
        }
        let mut out = Vec::with_capacity(pc);
        for item in &self.items {
            match item {
                Item::Op(b) => out.push(*b),
                Item::Push(bytes) => {
                    out.push(0x5f + bytes.len() as u8);
                    out.extend_from_slice(bytes);
                }
                Item::Label(_) => out.push(0x5b),
                Item::PushLabel(name) => {
                    let target = *labels.get(name).expect("label defined");
                    out.push(0x61);
                    out.extend_from_slice(&target.to_be_bytes());
                }
            }
        }
        out
    }
}

fn emit_revert0(asm: &mut Asm) {
    asm.push0();
    asm.push0();
    asm.op(0xfd);
}

fn emit_sload_const(asm: &mut Asm, slot: u8) {
    asm.push_u8(slot);
    asm.op(0x54);
}

fn emit_sstore_const(asm: &mut Asm, slot: u8) {
    asm.push_u8(slot);
    asm.op(0x55);
}

fn emit_calldata_load(asm: &mut Asm, offset: u16) {
    if offset <= 0xff {
        asm.push_u8(offset as u8);
    } else {
        asm.push_u16(offset);
    }
    asm.op(0x35);
}

fn emit_return_word_from_stack(asm: &mut Asm) {
    asm.push0();
    asm.op(0x52); // MSTORE(0, value)
    asm.push_u8(0x20);
    asm.push0();
    asm.op(0xf3); // RETURN(0, 32)
}

fn emit_return_const(asm: &mut Asm, value: u8) {
    asm.push_u8(value);
    emit_return_word_from_stack(asm);
}

fn emit_event_topic(asm: &mut Asm, topic: Word) {
    asm.push32(topic);
    asm.push0();
    asm.push0();
    asm.op(0xa1); // LOG1 (stack effects only; event scanner records the PUSH32 topic)
}

fn emit_dispatcher(asm: &mut Asm, entries: &[([u8; 4], &str)]) {
    asm.push0();
    asm.op(0x35); // CALLDATALOAD(0)
    asm.push_u8(0xe0);
    asm.op(0x1c); // SHR(224) -> selector
    for (sel, label) in entries {
        asm.op(0x80); // DUP1
        asm.push4(*sel);
        asm.op(0x14); // EQ
        asm.push_label(label);
        asm.op(0x57); // JUMPI
    }
    asm.op(0x50); // POP selector
    emit_revert0(asm);
}

fn emit_supports_interface(asm: &mut Asm, prefix: &str, ids: &[[u8; 4]]) {
    let label = format!("{prefix}_si");
    let true_label = format!("{prefix}_si_true");
    asm.label(&label);
    asm.op(0x50); // POP dispatcher selector
    emit_calldata_load(asm, 4);
    asm.push_u8(0xe0);
    asm.op(0x1c); // SHR -> bytes4 interface id
    for id in ids {
        asm.op(0x80); // DUP1
        asm.push4(*id);
        asm.op(0x14); // EQ
        asm.push_label(&true_label);
        asm.op(0x57); // JUMPI
    }
    asm.op(0x50); // POP id
    emit_return_const(asm, 0);
    asm.label(&true_label);
    asm.op(0x50); // POP id
    emit_return_const(asm, 1);
}

fn emit_locked_handler(asm: &mut Asm, prefix: &str, lock_slot: u8, emit_event: bool) {
    let label = format!("{prefix}_locked");
    asm.label(&label);
    asm.op(0x50); // POP selector
    if emit_event {
        emit_event_topic(asm, TOPIC_LOCKED);
    }
    emit_sload_const(asm, lock_slot);
    emit_return_word_from_stack(asm);
}

fn emit_validate_call(
    asm: &mut Asm,
    via_call: bool,
    check_success: bool,
    revert_label: &str,
    inverted: bool,
) {
    asm.push4(SEL_VALIDATE_TRANSFER);
    asm.push_u8(0xe0);
    asm.op(0x1b); // SHL -> selector in high bytes of word
    asm.push0();
    asm.op(0x52); // MSTORE(0, selector_word)
    // Push call args in reverse stack order: retSize, retOffset, argsSize, argsOffset,
    // [value], target, gas.
    asm.push0();
    asm.push0();
    asm.push_u8(0x84);
    asm.push0();
    if via_call {
        asm.push0();
    }
    asm.push0();
    asm.op(0x5a); // GAS
    if via_call {
        asm.op(0xf1); // CALL
    } else {
        asm.op(0xfa); // STATICCALL
    }
    if check_success {
        if inverted {
            // Jump to revert when success is truthy (inverted status polarity).
            asm.push_label(revert_label);
            asm.op(0x57);
        } else {
            asm.op(0x15); // ISZERO(success)
            asm.push_label(revert_label);
            asm.op(0x57); // JUMPI to revert on failure
        }
    } else {
        asm.op(0x50); // POP unchecked success
    }
}

#[derive(Clone, Copy, Debug, Default)]
enum LockCheck {
    #[default]
    None,
    BeforeWrite,
    InvertedBeforeWrite,
    AfterWrite,
}

#[derive(Clone, Copy, Debug, Default)]
enum RentalClear {
    #[default]
    None,
    Both,
    UserSlot,
    ExpiresSlot,
    WrongSlot,
    Conditional,
    InvertedConditional,
}

#[derive(Clone, Copy, Debug, Default)]
enum ValidateMode {
    #[default]
    None,
    CheckedStatic,
    CheckedStaticIfNonzero,
    UncheckedStatic,
    CheckedCall,
    InvertedStatusStatic,
    AfterWriteStatic,
}

#[derive(Clone, Copy, Debug, Default)]
struct TransferOpts {
    lock_check: LockCheck,
    rental_clear: RentalClear,
    rented_revert: bool,
    rented_revert_masked_user: bool,
    validate: ValidateMode,
}

const SLOT_OWNER: u8 = 0;
const SLOT_USER: u8 = 1;
const SLOT_EXPIRES: u8 = 2;
const SLOT_LOCK: u8 = 4;
const SLOT_APPROVAL: u8 = 5;
const SLOT_VALIDATOR: u8 = 6;
const SLOT_OPERATOR: u8 = 7;
const SLOT_ROLE: u8 = 8;
const SLOT_OWNER_MAP: u8 = 9;
const SLOT_LOCK_MAP: u8 = 10;
const AUTH_ADDR_LEADING_ZERO: [u8; 20] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x12, 0x34, 0x56, 0x78,
];

fn emit_transfer_handler(asm: &mut Asm, prefix: &str, opts: TransferOpts) {
    let entry = format!("{prefix}_entry");
    let revert = format!("{prefix}_revert");
    let cont = format!("{prefix}_cont");
    asm.label(&entry);
    asm.op(0x50); // POP selector

    match opts.lock_check {
        LockCheck::BeforeWrite => {
            emit_sload_const(asm, SLOT_LOCK);
            asm.push_label(&revert);
            asm.op(0x57); // if locked -> revert
        }
        LockCheck::InvertedBeforeWrite => {
            emit_sload_const(asm, SLOT_LOCK);
            asm.op(0x15); // ISZERO(locked)
            asm.push_label(&revert);
            asm.op(0x57); // inverted: if unlocked -> revert
        }
        LockCheck::AfterWrite | LockCheck::None => {}
    }

    if opts.rented_revert {
        emit_sload_const(asm, SLOT_USER);
        if opts.rented_revert_masked_user {
            asm.push_bytes(&[0xff; 20]);
            asm.op(0x16); // AND(address mask, user word)
        }
        asm.op(0x15); // ISZERO(user) -> not rented
        asm.push_label(&cont);
        asm.op(0x57); // if user == 0 jump cont
        emit_revert0(asm);
        asm.label(&cont);
    }

    match opts.validate {
        ValidateMode::CheckedStatic => emit_validate_call(asm, false, true, &revert, false),
        ValidateMode::UncheckedStatic => emit_validate_call(asm, false, false, &revert, false),
        ValidateMode::CheckedCall => emit_validate_call(asm, true, true, &revert, false),
        ValidateMode::InvertedStatusStatic => emit_validate_call(asm, false, true, &revert, true),
        ValidateMode::CheckedStaticIfNonzero => {
            let skip = format!("{prefix}_validator_zero");
            emit_sload_const(asm, SLOT_VALIDATOR);
            asm.op(0x15); // ISZERO(validator) -> validator == 0
            asm.push_label(&skip);
            asm.op(0x57); // if validator == 0 skip validation
            emit_validate_call(asm, false, true, &revert, false);
            asm.label(&skip);
        }
        ValidateMode::AfterWriteStatic | ValidateMode::None => {}
    }

    // Ownership update: ownerSlot = calldata[36] (to)
    emit_calldata_load(asm, 0x24);
    emit_sstore_const(asm, SLOT_OWNER);

    match opts.rental_clear {
        RentalClear::Both => {
            asm.push0();
            emit_sstore_const(asm, SLOT_USER);
            asm.push0();
            emit_sstore_const(asm, SLOT_EXPIRES);
        }
        RentalClear::UserSlot => {
            asm.push0();
            emit_sstore_const(asm, SLOT_USER);
        }
        RentalClear::ExpiresSlot => {
            asm.push0();
            emit_sstore_const(asm, SLOT_EXPIRES);
        }
        RentalClear::WrongSlot => {
            asm.push0();
            emit_sstore_const(asm, SLOT_APPROVAL);
        }
        RentalClear::Conditional => {
            let skip = format!("{prefix}_clear_skip");
            emit_calldata_load(asm, 0x04);
            emit_calldata_load(asm, 0x24);
            asm.op(0x14); // EQ(from, to)
            asm.push_label(&skip);
            asm.op(0x57); // if from == to skip clear
            asm.push0();
            emit_sstore_const(asm, SLOT_USER);
            asm.push0();
            emit_sstore_const(asm, SLOT_EXPIRES);
            asm.label(&skip);
        }
        RentalClear::InvertedConditional => {
            let skip = format!("{prefix}_clear_skip");
            emit_calldata_load(asm, 0x04);
            emit_calldata_load(asm, 0x24);
            asm.op(0x14); // EQ(from, to)
            asm.op(0x15); // from != to
            asm.push_label(&skip);
            asm.op(0x57); // inverted: if from != to skip clear
            asm.push0();
            emit_sstore_const(asm, SLOT_USER);
            asm.push0();
            emit_sstore_const(asm, SLOT_EXPIRES);
            asm.label(&skip);
        }
        RentalClear::None => {}
    }

    if matches!(opts.lock_check, LockCheck::AfterWrite) {
        emit_sload_const(asm, SLOT_LOCK);
        asm.push_label(&revert);
        asm.op(0x57);
    }
    if matches!(opts.validate, ValidateMode::AfterWriteStatic) {
        emit_validate_call(asm, false, true, &revert, false);
    }

    asm.op(0x00); // STOP
    asm.label(&revert);
    emit_revert0(asm);
}

#[derive(Clone, Copy, Debug, Default)]
enum UserOfMode {
    #[default]
    Clean,
    CleanStrictGt,
    CleanLtTimestampExpires,
    CleanIszeroGtTimestampExpires,
    MissingCheck,
    InvertedLt,
    ComputedButUnused,
    PackedCleanLt,
    PackedCleanGt,
    PackedCleanLtTimestampExpires,
    PackedCleanIszeroGtTimestampExpires,
    PackedInvertedLt,
    PackedMissing,
}

fn emit_packed_user_expr(asm: &mut Asm) {
    emit_sload_const(asm, SLOT_USER);
    asm.push_bytes(&[0xff; 20]);
    asm.op(0x16); // AND(mask160, sload)
}

fn emit_packed_expires_expr(asm: &mut Asm) {
    emit_sload_const(asm, SLOT_USER);
    asm.push_u8(160);
    asm.op(0x1c); // SHR(sload, 160)
    asm.push_bytes(&[0xff; 8]);
    asm.op(0x16); // AND(mask64, shr)
}

fn emit_packed_lock_expr(asm: &mut Asm, bit_shift: u8) {
    emit_sload_const(asm, SLOT_LOCK);
    asm.push_u8(bit_shift);
    asm.op(0x1c); // SHR(sload, shift)
    asm.push_u8(1);
    asm.op(0x16); // AND(1, shr)
}

fn emit_user_of_handler(asm: &mut Asm, prefix: &str, mode: UserOfMode) {
    let entry = format!("{prefix}_userof");
    let active = format!("{prefix}_userof_active");
    asm.label(&entry);
    asm.op(0x50); // POP selector
    match mode {
        UserOfMode::Clean => {
            // expires >= block.timestamp  <=>  !(expires < block.timestamp)
            asm.op(0x42); // TIMESTAMP (right operand)
            emit_sload_const(asm, SLOT_EXPIRES);
            asm.op(0x10); // LT(expires, timestamp)
            asm.op(0x15); // ISZERO -> fresh
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_sload_const(asm, SLOT_USER);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::CleanStrictGt => {
            // expires > block.timestamp
            asm.op(0x42);
            emit_sload_const(asm, SLOT_EXPIRES);
            asm.op(0x11); // GT(expires, timestamp)
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_sload_const(asm, SLOT_USER);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::CleanLtTimestampExpires => {
            // block.timestamp < expires
            emit_sload_const(asm, SLOT_EXPIRES);
            asm.op(0x42);
            asm.op(0x10); // LT(timestamp, expires)
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_sload_const(asm, SLOT_USER);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::CleanIszeroGtTimestampExpires => {
            // !(block.timestamp > expires)
            emit_sload_const(asm, SLOT_EXPIRES);
            asm.op(0x42);
            asm.op(0x11); // GT(timestamp, expires)
            asm.op(0x15); // ISZERO
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_sload_const(asm, SLOT_USER);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::MissingCheck => {
            emit_sload_const(asm, SLOT_USER);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::InvertedLt => {
            // expires < block.timestamp -> returns user when expired (inverted)
            asm.op(0x42);
            emit_sload_const(asm, SLOT_EXPIRES);
            asm.op(0x10); // LT(expires, timestamp)
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_sload_const(asm, SLOT_USER);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::ComputedButUnused => {
            asm.op(0x42);
            emit_sload_const(asm, SLOT_EXPIRES);
            asm.op(0x10);
            asm.op(0x15);
            asm.op(0x50); // POP unused comparison
            emit_sload_const(asm, SLOT_USER);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::PackedCleanLt => {
            asm.op(0x42);
            emit_packed_expires_expr(asm);
            asm.op(0x10); // LT(expires, timestamp)
            asm.op(0x15); // ISZERO -> fresh
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_packed_user_expr(asm);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::PackedCleanGt => {
            asm.op(0x42);
            emit_packed_expires_expr(asm);
            asm.op(0x11); // GT(expires, timestamp)
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_packed_user_expr(asm);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::PackedCleanLtTimestampExpires => {
            emit_packed_expires_expr(asm);
            asm.op(0x42);
            asm.op(0x10); // LT(timestamp, expires)
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_packed_user_expr(asm);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::PackedCleanIszeroGtTimestampExpires => {
            emit_packed_expires_expr(asm);
            asm.op(0x42);
            asm.op(0x11); // GT(timestamp, expires)
            asm.op(0x15); // ISZERO
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_packed_user_expr(asm);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::PackedInvertedLt => {
            asm.op(0x42);
            emit_packed_expires_expr(asm);
            asm.op(0x10); // LT(expires, timestamp) -> active when expired
            asm.push_label(&active);
            asm.op(0x57);
            emit_return_const(asm, 0);
            asm.label(&active);
            emit_packed_user_expr(asm);
            emit_return_word_from_stack(asm);
        }
        UserOfMode::PackedMissing => {
            emit_packed_user_expr(asm);
            emit_return_word_from_stack(asm);
        }
    }
}

fn emit_mapping_sload_solidity(asm: &mut Asm, slot: u8, calldata_off: u16) {
    // Solidity mapping layout: keccak256(abi.encode(key, slot)).
    emit_calldata_load(asm, calldata_off);
    asm.push0();
    asm.op(0x52); // mstore(0, key)
    asm.push_u8(slot);
    asm.push_u8(0x20);
    asm.op(0x52); // mstore(32, slot)
    asm.push_u8(0x40);
    asm.push0();
    asm.op(0x20); // keccak256(0, 64)
    asm.op(0x54); // sload
}

fn emit_mapping_sload_vyper(asm: &mut Asm, slot: u8, key_off: u16) {
    // Vyper mapping layout: keccak256(abi.encode(slot, key)).
    emit_calldata_load(asm, key_off);
    asm.push_u8(0x20);
    asm.op(0x52); // mstore(32, key)
    asm.push_u8(slot);
    asm.push0();
    asm.op(0x52); // mstore(0, slot)
    asm.push_u8(0x40);
    asm.push0();
    asm.op(0x20); // keccak256(0, 64)
    asm.op(0x54); // sload
}

fn emit_role_check(asm: &mut Asm, vyper_order: bool, revert_label: &str) {
    // require(roles[msg.sender]) with grading via mapping slot dependency on CALLER.
    if vyper_order {
        asm.op(0x33);
        asm.push_u8(0x20);
        asm.op(0x52); // mstore(32, caller)
        asm.push_u8(SLOT_ROLE);
        asm.push0();
        asm.op(0x52); // mstore(0, slot)
    } else {
        asm.op(0x33);
        asm.push0();
        asm.op(0x52); // mstore(0, caller)
        asm.push_u8(SLOT_ROLE);
        asm.push_u8(0x20);
        asm.op(0x52); // mstore(32, slot)
    }
    asm.push_u8(0x40);
    asm.push0();
    asm.op(0x20); // keccak256(0, 64)
    asm.op(0x54); // sload(role slot)
    asm.op(0x15); // ISZERO(role)
    asm.push_label(revert_label);
    asm.op(0x57); // revert if role is zero
}

#[derive(Clone, Copy, Debug, Default)]
enum SetUserAuth {
    #[default]
    OwnerEq,
    OwnerOrOperator,
    OriginEq,
    OwnerConst,
    OwnerVyperMapping,
    Missing,
    Inverted,
    AfterWrite,
}

fn emit_set_user_handler(asm: &mut Asm, prefix: &str, auth: SetUserAuth) {
    let entry = format!("{prefix}_setuser");
    let revert = format!("{prefix}_setuser_revert");
    asm.label(&entry);
    asm.op(0x50); // POP selector
    match auth {
        SetUserAuth::OwnerEq => {
            asm.op(0x33); // CALLER
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14); // EQ
            asm.op(0x15); // ISZERO
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::OwnerOrOperator => {
            asm.op(0x33);
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.op(0x33);
            emit_sload_const(asm, SLOT_OPERATOR);
            asm.op(0x14);
            asm.op(0x17); // OR
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::OriginEq => {
            asm.op(0x32); // ORIGIN
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::OwnerConst => {
            asm.op(0x33);
            asm.push_bytes(&AUTH_ADDR_LEADING_ZERO);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::OwnerVyperMapping => {
            asm.op(0x33);
            emit_mapping_sload_vyper(asm, SLOT_OWNER_MAP, 4);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::Inverted => {
            asm.op(0x33);
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::Missing | SetUserAuth::AfterWrite => {}
    }
    emit_calldata_load(asm, 0x24); // user
    emit_sstore_const(asm, SLOT_USER);
    emit_calldata_load(asm, 0x44); // expires
    emit_sstore_const(asm, SLOT_EXPIRES);
    if matches!(auth, SetUserAuth::AfterWrite) {
        asm.op(0x33);
        emit_sload_const(asm, SLOT_OWNER);
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label(&revert);
        asm.op(0x57);
    }
    asm.op(0x00);
    asm.label(&revert);
    emit_revert0(asm);
}

fn emit_packed_set_user_handler(asm: &mut Asm, prefix: &str, auth: SetUserAuth) {
    let entry = format!("{prefix}_setuser");
    let revert = format!("{prefix}_setuser_revert");
    asm.label(&entry);
    asm.op(0x50); // POP selector
    match auth {
        SetUserAuth::OwnerEq => {
            asm.op(0x33);
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::OriginEq => {
            asm.op(0x32);
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::OwnerVyperMapping => {
            asm.op(0x33);
            emit_mapping_sload_vyper(asm, SLOT_OWNER_MAP, 4);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::Inverted => {
            asm.op(0x33);
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        SetUserAuth::Missing
        | SetUserAuth::AfterWrite
        | SetUserAuth::OwnerOrOperator
        | SetUserAuth::OwnerConst => {}
    }
    emit_calldata_load(asm, 0x24); // user
    emit_calldata_load(asm, 0x44); // expires
    asm.push_u8(160);
    asm.op(0x1b); // SHL(expires, 160)
    asm.op(0x17); // OR(user, expires << 160)
    emit_sstore_const(asm, SLOT_USER);
    if matches!(auth, SetUserAuth::AfterWrite) {
        asm.op(0x33);
        emit_sload_const(asm, SLOT_OWNER);
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label(&revert);
        asm.op(0x57);
    }
    asm.op(0x00);
    asm.label(&revert);
    emit_revert0(asm);
}

#[derive(Clone, Copy, Debug, Default)]
enum ValidatorSetterAuth {
    #[default]
    OwnerEq,
    OwnerConst,
    OriginEq,
    RoleMappingSolidity,
    RoleMappingVyper,
    Missing,
    Inverted,
    AfterWrite,
}

fn emit_set_validator_handler(asm: &mut Asm, prefix: &str, auth: ValidatorSetterAuth) {
    let entry = format!("{prefix}_setvalidator");
    let revert = format!("{prefix}_setvalidator_revert");
    asm.label(&entry);
    asm.op(0x50);
    match auth {
        ValidatorSetterAuth::OwnerEq => {
            asm.op(0x33);
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        ValidatorSetterAuth::OwnerConst => {
            asm.op(0x33);
            asm.push_bytes(&AUTH_ADDR_LEADING_ZERO);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        ValidatorSetterAuth::OriginEq => {
            asm.op(0x32);
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        ValidatorSetterAuth::RoleMappingSolidity => {
            emit_role_check(asm, false, &revert);
        }
        ValidatorSetterAuth::RoleMappingVyper => {
            emit_role_check(asm, true, &revert);
        }
        ValidatorSetterAuth::Inverted => {
            asm.op(0x33);
            emit_sload_const(asm, SLOT_OWNER);
            asm.op(0x14);
            asm.push_label(&revert);
            asm.op(0x57);
        }
        ValidatorSetterAuth::Missing | ValidatorSetterAuth::AfterWrite => {}
    }
    emit_calldata_load(asm, 0x04);
    emit_sstore_const(asm, SLOT_VALIDATOR);
    if matches!(auth, ValidatorSetterAuth::AfterWrite) {
        asm.op(0x33);
        emit_sload_const(asm, SLOT_OWNER);
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label(&revert);
        asm.op(0x57);
    }
    asm.op(0x00);
    asm.label(&revert);
    emit_revert0(asm);
}

fn emit_get_validator_handler(asm: &mut Asm, prefix: &str) {
    let entry = format!("{prefix}_getvalidator");
    asm.label(&entry);
    asm.op(0x50);
    emit_sload_const(asm, SLOT_VALIDATOR);
    emit_return_word_from_stack(asm);
}

fn emit_expires_handler(asm: &mut Asm, prefix: &str) {
    let entry = format!("{prefix}_userexpires");
    asm.label(&entry);
    asm.op(0x50);
    emit_sload_const(asm, SLOT_EXPIRES);
    emit_return_word_from_stack(asm);
}

fn emit_owner_of_handler(asm: &mut Asm, prefix: &str) {
    let entry = format!("{prefix}_ownerof");
    asm.label(&entry);
    asm.op(0x50);
    emit_sload_const(asm, SLOT_OWNER);
    emit_return_word_from_stack(asm);
}

// ---------------------------------------------------------------------------
// Symbolic evaluator and CFG
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Lt,
    Gt,
    Shl,
    Shr,
    And,
    Or,
    Xor,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Val {
    Const(Word),
    Calldata(Box<Val>),
    Caller,
    Origin,
    Address,
    Timestamp,
    CallValue,
    CalldataSize,
    SLoad(Box<Val>),
    Keccak(Vec<Val>),
    Mem(Box<Val>),
    Bin(BinOp, Box<Val>, Box<Val>),
    Not(Box<Val>),
    BitNot(Box<Val>),
    CallSuccess(Option<[u8; 4]>),
    Unknown(String),
}

fn val_const_u64(v: &Val) -> Option<u64> {
    match v {
        Val::Const(w) => word_as_u64(w),
        _ => None,
    }
}

fn is_zero_const(v: &Val) -> bool {
    matches!(v, Val::Const(w) if word_is_zero(w))
}

fn is_sload(v: &Val) -> bool {
    matches!(v, Val::SLoad(_))
}

fn is_sload_derived(v: &Val) -> bool {
    match v {
        Val::SLoad(_) => true,
        Val::Bin(BinOp::And | BinOp::Or | BinOp::Shr | BinOp::Shl, a, b) => {
            is_sload_derived(a) || is_sload_derived(b)
        }
        _ => false,
    }
}

fn depends_on_caller(v: &Val) -> bool {
    match v {
        Val::Caller => true,
        Val::SLoad(slot) => depends_on_caller(slot),
        Val::Keccak(parts) => parts.iter().any(depends_on_caller),
        Val::Bin(_, a, b) => depends_on_caller(a) || depends_on_caller(b),
        Val::Not(inner) | Val::BitNot(inner) => depends_on_caller(inner),
        _ => false,
    }
}

fn collect_base_sload_slots(v: &Val, out: &mut BTreeSet<Val>) {
    match v {
        Val::SLoad(slot) => {
            out.insert(slot.as_ref().clone());
        }
        Val::Bin(BinOp::And | BinOp::Or | BinOp::Shr | BinOp::Shl, a, b) => {
            collect_base_sload_slots(a, out);
            collect_base_sload_slots(b, out);
        }
        Val::Not(inner) | Val::BitNot(inner) => collect_base_sload_slots(inner, out),
        _ => {}
    }
}

fn canonical_calldata_offset(selector: Option<[u8; 4]>, off: u64) -> Val {
    if let Some(s) = selector {
        let token_id_off =
            if s == SEL_LOCKED || s == SEL_SET_USER || s == SEL_USER_OF || s == SEL_USER_EXPIRES {
                Some(4)
            } else if s == SEL_TRANSFER_FROM
                || s == SEL_SAFE_TRANSFER_FROM_3
                || s == SEL_SAFE_TRANSFER_FROM_4
            {
                Some(68)
            } else {
                None
            };
        if token_id_off == Some(off) {
            return Val::Unknown("arg:tokenId".to_string());
        }
    }
    Val::Calldata(Box::new(Val::Const(word_from_u64(off))))
}

fn simplify_iszero(v: Val) -> Val {
    match v {
        Val::Const(w) => Val::Const(word_from_u64(if word_is_zero(&w) { 1 } else { 0 })),
        Val::Not(inner) => *inner,
        other => Val::Not(Box::new(other)),
    }
}

fn simplify_binary(op: BinOp, a: Val, b: Val) -> Val {
    let ca = match &a {
        Val::Const(w) => Some(*w),
        _ => None,
    };
    let cb = match &b {
        Val::Const(w) => Some(*w),
        _ => None,
    };
    if let (Some(x), Some(y)) = (ca, cb) {
        let folded = match op {
            BinOp::Add => Some(word_add(&x, &y)),
            BinOp::Sub => Some(word_sub(&x, &y)),
            BinOp::Eq => Some(word_from_u64(if x == y { 1 } else { 0 })),
            BinOp::Lt => Some(word_from_u64(if word_cmp(&x, &y).is_lt() { 1 } else { 0 })),
            BinOp::Gt => Some(word_from_u64(if word_cmp(&x, &y).is_gt() { 1 } else { 0 })),
            BinOp::Shl => {
                let s = word_as_u64(&y).unwrap_or(u64::MAX);
                Some(word_shl(&x, s))
            }
            BinOp::Shr => {
                let s = word_as_u64(&y).unwrap_or(u64::MAX);
                Some(word_shr(&x, s))
            }
            BinOp::And => {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = x[i] & y[i];
                }
                Some(out)
            }
            BinOp::Or => {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = x[i] | y[i];
                }
                Some(out)
            }
            BinOp::Xor => {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = x[i] ^ y[i];
                }
                Some(out)
            }
            BinOp::Mul | BinOp::Div | BinOp::Mod => None,
        };
        if let Some(w) = folded {
            return Val::Const(w);
        }
    }
    if matches!(op, BinOp::Eq) && a == b {
        return Val::Const(word_from_u64(1));
    }
    if matches!(op, BinOp::Eq | BinOp::And | BinOp::Or | BinOp::Xor) && a > b {
        return Val::Bin(op, Box::new(b), Box::new(a));
    }
    Val::Bin(op, Box::new(a), Box::new(b))
}

fn eval_binop_from_stack(op: u8, stack: &mut Vec<Val>) -> Val {
    let top = pop_val(stack);
    let next = pop_val(stack);
    match op {
        0x01 => simplify_binary(BinOp::Add, top, next),
        0x02 => Val::Bin(BinOp::Mul, Box::new(top), Box::new(next)),
        0x03 => simplify_binary(BinOp::Sub, top, next),
        0x04 => Val::Bin(BinOp::Div, Box::new(top), Box::new(next)),
        0x06 => Val::Bin(BinOp::Mod, Box::new(top), Box::new(next)),
        0x10 => simplify_binary(BinOp::Lt, top, next),
        0x11 => simplify_binary(BinOp::Gt, top, next),
        0x14 => simplify_binary(BinOp::Eq, top, next),
        0x16 => simplify_binary(BinOp::And, top, next),
        0x17 => simplify_binary(BinOp::Or, top, next),
        0x18 => simplify_binary(BinOp::Xor, top, next),
        0x1b => {
            // SHL: top is shift, next is value -> value << shift
            let shift = top;
            let value = next;
            simplify_binary(BinOp::Shl, value, shift)
        }
        0x1c => {
            // SHR: top is shift, next is value -> value >> shift
            let shift = top;
            let value = next;
            simplify_binary(BinOp::Shr, value, shift)
        }
        _ => Val::Unknown(format!("op_{op:02x}")),
    }
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack
        .pop()
        .unwrap_or_else(|| Val::Unknown("stack_underflow".to_string()))
}

fn word_selector_from_val(v: &Val) -> Option<[u8; 4]> {
    match v {
        Val::Const(w) if w[..4].iter().any(|&b| b != 0) => Some([w[0], w[1], w[2], w[3]]),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct Guard {
    expr: Val,
    truth: bool,
}

#[derive(Clone, Debug)]
struct Write {
    slot: Val,
    value: Val,
    pc: usize,
    guard_len: usize,
}

#[derive(Clone, Debug)]
struct SymState {
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
    guards: Vec<Guard>,
    writes: Vec<Write>,
    calls: BTreeSet<[u8; 4]>,
    selection: Option<[u8; 4]>,
    steps: usize,
}

#[derive(Clone, Debug)]
struct Outcome {
    guards: Vec<Guard>,
    writes: Vec<Write>,
    return_val: Option<Val>,
    calls: BTreeSet<[u8; 4]>,
}

#[derive(Clone, Debug, Default)]
struct Flow {
    outcomes: Vec<Outcome>,
    sloads: BTreeSet<Val>,
    called_selectors: BTreeSet<[u8; 4]>,
    truncated: bool,
}

const MAX_STATES_PER_FUNCTION: usize = 1024;
const MAX_STEPS_PER_PATH: usize = 4096;

fn add_guard(guards: &mut Vec<Guard>, cond: Val, truth: bool) -> bool {
    fn rec(guards: &mut Vec<Guard>, cond: Val, truth: bool, depth: u8) -> bool {
        if depth > 16 {
            guards.push(Guard { expr: cond, truth });
            return true;
        }
        match cond {
            Val::Not(inner) => rec(guards, *inner, !truth, depth + 1),
            Val::Const(w) => word_is_zero(&w) != truth,
            other => {
                guards.push(Guard { expr: other, truth });
                true
            }
        }
    }
    rec(guards, cond, truth, 0)
}

fn execute_op(st: &mut SymState, insn: &Instruction, flow: &mut Flow) {
    let b = insn.opcode.byte;
    match b {
        0x5f => st.stack.push(Val::Const(word_zero())),
        0x60..=0x7f => st
            .stack
            .push(Val::Const(word_from_be_slice(&insn.immediate))),
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            let val = if st.stack.len() > depth {
                st.stack[st.stack.len() - 1 - depth].clone()
            } else {
                Val::Unknown("dup_underflow".to_string())
            };
            st.stack.push(val);
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            if st.stack.len() > depth {
                let top = st.stack.len() - 1;
                st.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = pop_val(&mut st.stack);
        }
        0x01..=0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16..=0x18 | 0x1b | 0x1c => {
            let val = eval_binop_from_stack(b, &mut st.stack);
            st.stack.push(val);
        }
        0x15 => {
            let v = pop_val(&mut st.stack);
            st.stack.push(simplify_iszero(v));
        }
        0x19 => {
            let v = pop_val(&mut st.stack);
            st.stack.push(Val::BitNot(Box::new(v)));
        }
        0x20 => {
            let off = pop_val(&mut st.stack);
            let size = pop_val(&mut st.stack);
            let key = if let (Some(o), Some(sz)) = (val_const_u64(&off), val_const_u64(&size))
                && sz <= 256
                && sz.is_multiple_of(32)
            {
                let mut parts = Vec::new();
                let mut addr = o;
                for _ in 0..(sz / 32) {
                    let word = st
                        .mem
                        .get(&addr)
                        .cloned()
                        .unwrap_or_else(|| Val::Mem(Box::new(Val::Const(word_from_u64(addr)))));
                    parts.push(word);
                    addr = addr.saturating_add(32);
                }
                Val::Keccak(parts)
            } else {
                Val::Unknown("keccak256".to_string())
            };
            st.stack.push(key);
        }
        0x30 => st.stack.push(Val::Address),
        0x32 => st.stack.push(Val::Origin),
        0x33 => st.stack.push(Val::Caller),
        0x34 => st.stack.push(Val::CallValue),
        0x35 => {
            let off = pop_val(&mut st.stack);
            let loaded = if let Some(o) = val_const_u64(&off) {
                canonical_calldata_offset(st.selection, o)
            } else {
                Val::Calldata(Box::new(off))
            };
            st.stack.push(loaded);
        }
        0x36 => st.stack.push(Val::CalldataSize),
        0x42 => st.stack.push(Val::Timestamp),
        0x51 => {
            let off = pop_val(&mut st.stack);
            if let Some(o) = val_const_u64(&off)
                && let Some(v) = st.mem.get(&o)
            {
                st.stack.push(v.clone());
            } else {
                st.stack.push(Val::Mem(Box::new(off)));
            }
        }
        0x52 => {
            let off = pop_val(&mut st.stack);
            let val = pop_val(&mut st.stack);
            if let Some(o) = val_const_u64(&off) {
                st.mem.insert(o, val);
            }
        }
        0x54 => {
            let slot = pop_val(&mut st.stack);
            let loaded = Val::SLoad(Box::new(slot));
            flow.sloads.insert(loaded.clone());
            st.stack.push(loaded);
        }
        0x55 => {
            let slot = pop_val(&mut st.stack);
            let value = pop_val(&mut st.stack);
            st.writes.push(Write {
                slot,
                value,
                pc: insn.pc,
                guard_len: st.guards.len(),
            });
        }
        0xa0..=0xa4 => {
            let n = (b - 0xa0) as usize;
            for _ in 0..(2 + n) {
                let _ = pop_val(&mut st.stack);
            }
        }
        0xfa | 0xf4 | 0xf2 => {
            // STATICCALL / DELEGATECALL / CALLCODE: 6 inputs
            let _gas = pop_val(&mut st.stack);
            let _addr = pop_val(&mut st.stack);
            let in_off = pop_val(&mut st.stack);
            let _in_size = pop_val(&mut st.stack);
            let _out_off = pop_val(&mut st.stack);
            let _out_size = pop_val(&mut st.stack);
            let sel = val_const_u64(&in_off)
                .and_then(|o| st.mem.get(&o))
                .and_then(word_selector_from_val);
            if let Some(s) = sel {
                st.calls.insert(s);
            }
            st.stack.push(Val::CallSuccess(sel));
        }
        0xf1 => {
            // CALL: 7 inputs
            let _gas = pop_val(&mut st.stack);
            let _addr = pop_val(&mut st.stack);
            let _value = pop_val(&mut st.stack);
            let in_off = pop_val(&mut st.stack);
            let _in_size = pop_val(&mut st.stack);
            let _out_off = pop_val(&mut st.stack);
            let _out_size = pop_val(&mut st.stack);
            let sel = val_const_u64(&in_off)
                .and_then(|o| st.mem.get(&o))
                .and_then(word_selector_from_val);
            if let Some(s) = sel {
                st.calls.insert(s);
            }
            st.stack.push(Val::CallSuccess(sel));
        }
        _ => {
            let inputs = insn.opcode.inputs as usize;
            let outputs = insn.opcode.outputs as usize;
            for _ in 0..inputs {
                let _ = pop_val(&mut st.stack);
            }
            for _ in 0..outputs {
                st.stack.push(Val::Unknown(insn.opcode.name.to_string()));
            }
        }
    }
}

fn return_value_from(st: &SymState, off: &Val, size: &Val) -> Val {
    if val_const_u64(off) == Some(0)
        && val_const_u64(size) == Some(32)
        && let Some(v) = st.mem.get(&0)
    {
        return v.clone();
    }
    Val::Unknown("return_data".to_string())
}

fn explore_function(
    cfg: &Cfg,
    insns: &[Instruction],
    entry_pc: usize,
    selection: Option<[u8; 4]>,
    max_states: usize,
) -> Flow {
    let mut flow = Flow::default();
    if !cfg.blocks.contains_key(&entry_pc) {
        return flow;
    }
    let init = SymState {
        stack: vec![Val::Unknown("dispatcher_selector".to_string())],
        mem: BTreeMap::new(),
        guards: Vec::new(),
        writes: Vec::new(),
        calls: BTreeSet::new(),
        selection,
        steps: 0,
    };
    let mut work: Vec<(usize, SymState)> = vec![(entry_pc, init)];
    let mut explored = 0usize;
    while let Some((pc, mut st)) = work.pop() {
        if explored >= max_states {
            flow.truncated = true;
            break;
        }
        explored += 1;
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let mut moved = false;
        let mut i = blk.start_idx;
        while i < blk.end_idx {
            if st.steps >= MAX_STEPS_PER_PATH {
                flow.truncated = true;
                break;
            }
            st.steps += 1;
            let insn = &insns[i];
            let b = insn.opcode.byte;
            if b == 0x57 {
                let _dest = pop_val(&mut st.stack);
                let cond = pop_val(&mut st.stack);
                let true_target = blk
                    .edges
                    .iter()
                    .find(|e| matches!(e.kind, EdgeKind::True))
                    .map(|e| e.to);
                let false_target = blk
                    .edges
                    .iter()
                    .find(|e| matches!(e.kind, EdgeKind::False))
                    .map(|e| e.to);
                if let Some(target) = true_target {
                    let mut s = st.clone();
                    if add_guard(&mut s.guards, cond.clone(), true) {
                        work.push((target, s));
                    }
                }
                if let Some(target) = false_target {
                    let mut s = st.clone();
                    if add_guard(&mut s.guards, cond, false) {
                        work.push((target, s));
                    }
                }
                moved = true;
                break;
            }
            if b == 0x56 {
                let _dest = pop_val(&mut st.stack);
                if let Some(edge) = blk.edges.iter().find(|e| matches!(e.kind, EdgeKind::Jump)) {
                    work.push((edge.to, st.clone()));
                }
                moved = true;
                break;
            }
            if b == 0x00 {
                flow.outcomes.push(Outcome {
                    guards: st.guards.clone(),
                    writes: st.writes.clone(),
                    return_val: None,
                    calls: st.calls.clone(),
                });
                moved = true;
                break;
            }
            if b == 0xf3 {
                let off = pop_val(&mut st.stack);
                let size = pop_val(&mut st.stack);
                let ret = return_value_from(&st, &off, &size);
                flow.outcomes.push(Outcome {
                    guards: st.guards.clone(),
                    writes: st.writes.clone(),
                    return_val: Some(ret),
                    calls: st.calls.clone(),
                });
                moved = true;
                break;
            }
            if b == 0xfd || b == 0xfe {
                moved = true;
                break;
            }
            if b == 0xff {
                flow.outcomes.push(Outcome {
                    guards: st.guards.clone(),
                    writes: st.writes.clone(),
                    return_val: None,
                    calls: st.calls.clone(),
                });
                moved = true;
                break;
            }
            execute_op(&mut st, insn, &mut flow);
            i += 1;
        }
        if !moved
            && i >= blk.end_idx
            && let Some(edge) = blk
                .edges
                .iter()
                .find(|e| matches!(e.kind, EdgeKind::Fallthrough))
        {
            work.push((edge.to, st));
        }
    }
    for outcome in &flow.outcomes {
        flow.called_selectors.extend(outcome.calls.iter().copied());
    }
    flow
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeKind {
    Fallthrough,
    Jump,
    True,
    False,
}

#[derive(Clone, Debug)]
struct Edge {
    to: usize,
    kind: EdgeKind,
}

#[derive(Clone, Debug)]
struct Block {
    start_idx: usize,
    end_idx: usize,
    edges: Vec<Edge>,
}

#[derive(Clone, Debug, Default)]
struct Cfg {
    blocks: BTreeMap<usize, Block>,
}

fn is_control_end(b: u8) -> bool {
    matches!(b, 0x00 | 0x56 | 0x57 | 0xf3 | 0xfd | 0xfe | 0xff)
}

fn static_jump_target(insns: &[Instruction], block_start: usize, jump_idx: usize) -> Option<usize> {
    if jump_idx <= block_start {
        return None;
    }
    let prev = &insns[jump_idx - 1];
    if prev.opcode.is_push() {
        prev.imm_as_u64().and_then(|v| usize::try_from(v).ok())
    } else {
        None
    }
}

impl Cfg {
    fn build(insns: &[Instruction]) -> Self {
        if insns.is_empty() {
            return Self::default();
        }
        let mut leaders: BTreeSet<usize> = BTreeSet::new();
        leaders.insert(0);
        let mut jumpdest_pcs: BTreeSet<usize> = BTreeSet::new();
        for (idx, insn) in insns.iter().enumerate() {
            if insn.opcode.byte == 0x5b {
                leaders.insert(idx);
                jumpdest_pcs.insert(insn.pc);
            }
            if is_control_end(insn.opcode.byte) && idx + 1 < insns.len() {
                leaders.insert(idx + 1);
            }
        }
        let leader_vec: Vec<usize> = leaders.into_iter().collect();
        let mut blocks = BTreeMap::new();
        for (i, &start_idx) in leader_vec.iter().enumerate() {
            let end_idx = if i + 1 < leader_vec.len() {
                leader_vec[i + 1]
            } else {
                insns.len()
            };
            if start_idx >= end_idx {
                continue;
            }
            let start_pc = insns[start_idx].pc;
            let last_idx = end_idx - 1;
            let last = &insns[last_idx];
            let next_pc = if end_idx < insns.len() {
                Some(insns[end_idx].pc)
            } else {
                None
            };
            let mut edges = Vec::new();
            match last.opcode.byte {
                0x56 => {
                    if let Some(target) = static_jump_target(insns, start_idx, last_idx)
                        && jumpdest_pcs.contains(&target)
                    {
                        edges.push(Edge {
                            to: target,
                            kind: EdgeKind::Jump,
                        });
                    }
                }
                0x57 => {
                    if let Some(target) = static_jump_target(insns, start_idx, last_idx)
                        && jumpdest_pcs.contains(&target)
                    {
                        edges.push(Edge {
                            to: target,
                            kind: EdgeKind::True,
                        });
                    }
                    if let Some(fall) = next_pc {
                        edges.push(Edge {
                            to: fall,
                            kind: EdgeKind::False,
                        });
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
                _ => {
                    if let Some(fall) = next_pc {
                        edges.push(Edge {
                            to: fall,
                            kind: EdgeKind::Fallthrough,
                        });
                    }
                }
            }
            blocks.insert(
                start_pc,
                Block {
                    start_idx,
                    end_idx,
                    edges,
                },
            );
        }
        Self { blocks }
    }

    fn reachable_from(&self, entry_pc: usize) -> BTreeSet<usize> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if self.blocks.contains_key(&entry_pc) {
            visited.insert(entry_pc);
            queue.push_back(entry_pc);
        }
        while let Some(pc) = queue.pop_front() {
            if visited.len() > 16384 {
                break;
            }
            if let Some(blk) = self.blocks.get(&pc) {
                for edge in &blk.edges {
                    if self.blocks.contains_key(&edge.to) && visited.insert(edge.to) {
                        queue.push_back(edge.to);
                    }
                }
            }
        }
        visited
    }
}

fn parse_dispatcher(cfg: &Cfg, insns: &[Instruction]) -> BTreeMap<[u8; 4], usize> {
    let mut out = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut current = Some(0usize);
    while let Some(pc) = current {
        if !visited.insert(pc) || visited.len() > 4096 {
            break;
        }
        let Some(blk) = cfg.blocks.get(&pc) else {
            break;
        };
        let last = &insns[blk.end_idx - 1];
        if last.opcode.byte == 0x57 {
            let mut sel = None;
            for insn in &insns[blk.start_idx..blk.end_idx] {
                if insn.opcode.byte == 0x63 && insn.immediate.len() == 4 {
                    sel = Some([
                        insn.immediate[0],
                        insn.immediate[1],
                        insn.immediate[2],
                        insn.immediate[3],
                    ]);
                }
            }
            if let Some(s) = sel
                && let Some(edge) = blk.edges.iter().find(|e| matches!(e.kind, EdgeKind::True))
            {
                out.entry(s).or_insert(edge.to);
            }
            current = blk
                .edges
                .iter()
                .find(|e| matches!(e.kind, EdgeKind::False))
                .map(|e| e.to);
        } else if last.opcode.byte == 0x56 {
            current = blk
                .edges
                .iter()
                .find(|e| matches!(e.kind, EdgeKind::Jump))
                .map(|e| e.to);
        } else if matches!(last.opcode.byte, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff) {
            current = None;
        } else {
            current = blk
                .edges
                .iter()
                .find(|e| matches!(e.kind, EdgeKind::Fallthrough))
                .map(|e| e.to);
        }
    }
    out
}

fn scan_event_topics(
    cfg: &Cfg,
    insns: &[Instruction],
    reachable: &BTreeSet<usize>,
) -> BTreeSet<Word> {
    let mut topics = BTreeSet::new();
    for pc in reachable {
        let Some(blk) = cfg.blocks.get(pc) else {
            continue;
        };
        let slice = &insns[blk.start_idx..blk.end_idx];
        let has_log = slice.iter().any(|i| (0xa0..=0xa4).contains(&i.opcode.byte));
        if !has_log {
            continue;
        }
        for insn in slice {
            if insn.opcode.byte == 0x7f && insn.immediate.len() == 32 {
                let mut w = [0u8; 32];
                w.copy_from_slice(&insn.immediate);
                topics.insert(w);
            }
        }
    }
    topics
}

// ---------------------------------------------------------------------------
// Guard / polarity / dominance helpers
// ---------------------------------------------------------------------------

fn proves_value_zero(guards: &[Guard], target: &Val) -> bool {
    for g in guards {
        if !g.truth && &g.expr == target {
            return true;
        }
        if g.truth
            && let Val::Bin(BinOp::Eq, a, b) = &g.expr
            && ((a.as_ref() == target && is_zero_const(b))
                || (b.as_ref() == target && is_zero_const(a)))
        {
            return true;
        }
    }
    false
}

fn proves_unlocked(guards: &[Guard], lock_val: Option<&Val>) -> bool {
    match lock_val {
        Some(lv) => proves_value_zero(guards, lv),
        None => guards.iter().any(|g| {
            (!g.truth && is_sload(&g.expr))
                || (g.truth
                    && matches!(
                        &g.expr,
                        Val::Bin(BinOp::Eq, a, b)
                            if (is_sload(a) && is_zero_const(b))
                                || (is_sload(b) && is_zero_const(a))
                    ))
        }),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimeRelation {
    FreshStrict,
    FreshInclusive,
    ExpiredStrict,
    ExpiredInclusive,
}

fn classify_lt(a: &Val, b: &Val, truth: bool) -> Option<TimeRelation> {
    // a < b
    if is_sload_derived(a) && matches!(b, Val::Timestamp) {
        Some(if truth {
            TimeRelation::ExpiredStrict
        } else {
            TimeRelation::FreshInclusive
        })
    } else if matches!(a, Val::Timestamp) && is_sload_derived(b) {
        Some(if truth {
            TimeRelation::FreshStrict
        } else {
            TimeRelation::ExpiredInclusive
        })
    } else {
        None
    }
}

fn classify_gt(a: &Val, b: &Val, truth: bool) -> Option<TimeRelation> {
    // a > b
    if is_sload_derived(a) && matches!(b, Val::Timestamp) {
        Some(if truth {
            TimeRelation::FreshStrict
        } else {
            TimeRelation::ExpiredInclusive
        })
    } else if matches!(a, Val::Timestamp) && is_sload_derived(b) {
        Some(if truth {
            TimeRelation::ExpiredStrict
        } else {
            TimeRelation::FreshInclusive
        })
    } else {
        None
    }
}

fn guard_time_relation(g: &Guard) -> Option<TimeRelation> {
    match &g.expr {
        Val::Bin(BinOp::Lt, a, b) => classify_lt(a, b, g.truth),
        Val::Bin(BinOp::Gt, a, b) => classify_gt(a, b, g.truth),
        _ => None,
    }
}

fn proves_fresh(guards: &[Guard]) -> bool {
    guards.iter().any(|g| {
        matches!(
            guard_time_relation(g),
            Some(TimeRelation::FreshStrict | TimeRelation::FreshInclusive)
        )
    })
}

fn proves_expired(guards: &[Guard]) -> bool {
    guards.iter().any(|g| {
        matches!(
            guard_time_relation(g),
            Some(TimeRelation::ExpiredStrict | TimeRelation::ExpiredInclusive)
        )
    })
}

fn is_caller_eq_load(v: &Val) -> bool {
    if let Val::Bin(BinOp::Eq, a, b) = v {
        (matches!(a.as_ref(), Val::Caller) && is_sload_derived(b))
            || (matches!(b.as_ref(), Val::Caller) && is_sload_derived(a))
    } else {
        false
    }
}

fn is_caller_eq_const(v: &Val) -> bool {
    if let Val::Bin(BinOp::Eq, a, b) = v {
        let check = |c: &Val, other: &Val| {
            matches!(other, Val::Caller) && matches!(c, Val::Const(w) if !word_is_zero(w))
        };
        check(a, b) || check(b, a)
    } else {
        false
    }
}

fn is_caller_keyed_sload(v: &Val) -> bool {
    matches!(v, Val::SLoad(slot) if depends_on_caller(slot))
}

fn is_auth_atom(v: &Val) -> bool {
    is_caller_eq_load(v) || is_caller_eq_const(v) || is_caller_keyed_sload(v)
}

fn is_auth_expr(v: &Val) -> bool {
    if is_auth_atom(v) {
        return true;
    }
    match v {
        Val::Bin(BinOp::Or, a, b) => is_auth_expr(a) && is_auth_expr(b),
        Val::Bin(BinOp::Eq, a, b) => {
            let role_true = |x: &Val, y: &Val| {
                is_caller_keyed_sload(x) && matches!(y, Val::Const(w) if !word_is_zero(w))
            };
            role_true(a, b) || role_true(b, a)
        }
        _ => false,
    }
}

fn proves_authorized(guards: &[Guard]) -> bool {
    guards.iter().any(|g| g.truth && is_auth_expr(&g.expr))
}

fn proves_call_success(guards: &[Guard], sel: [u8; 4]) -> bool {
    guards.iter().any(|g| {
        g.truth
            && matches!(
                &g.expr,
                Val::CallSuccess(Some(s)) if *s == sel
            )
    })
}

fn is_calldata_offset(v: &Val, off: u64) -> bool {
    matches!(v, Val::Calldata(inner) if val_const_u64(inner) == Some(off))
}

fn is_from_to_eq(v: &Val) -> bool {
    if let Val::Bin(BinOp::Eq, a, b) = v {
        (is_calldata_offset(a, 4) && is_calldata_offset(b, 36))
            || (is_calldata_offset(a, 36) && is_calldata_offset(b, 4))
    } else {
        false
    }
}

fn proves_self_transfer(guards: &[Guard]) -> bool {
    guards.iter().any(|g| g.truth && is_from_to_eq(&g.expr))
}

fn proves_no_active_rental(
    guards: &[Guard],
    user_exprs: &BTreeSet<Val>,
    user_slots: &BTreeSet<Val>,
) -> bool {
    for g in guards {
        if !g.truth {
            if user_exprs.contains(&g.expr) {
                return true;
            }
            if let Val::SLoad(slot) = &g.expr
                && user_slots.contains(slot.as_ref())
            {
                return true;
            }
        }
        if g.truth
            && let Val::Bin(BinOp::Eq, a, b) = &g.expr
        {
            let expr_hit = (user_exprs.contains(a.as_ref()) && is_zero_const(b))
                || (user_exprs.contains(b.as_ref()) && is_zero_const(a));
            let slot_hit = (matches!(a.as_ref(), Val::SLoad(slot) if user_slots.contains(slot.as_ref()))
                && is_zero_const(b))
                || (matches!(b.as_ref(), Val::SLoad(slot) if user_slots.contains(slot.as_ref()))
                    && is_zero_const(a));
            if expr_hit || slot_hit {
                return true;
            }
        }
    }
    proves_expired(guards)
}

// ---------------------------------------------------------------------------
// Supports-interface parsing (ERC-165 wildcard rejection)
// ---------------------------------------------------------------------------

fn is_bytes4_arg(v: &Val) -> bool {
    match v {
        Val::Bin(BinOp::Shr, base, shift) => {
            matches!(base.as_ref(), Val::Calldata(_)) && val_const_u64(shift) == Some(224)
        }
        _ => false,
    }
}

fn const_word_selector(v: &Val) -> Option<[u8; 4]> {
    let Val::Const(w) = v else {
        return None;
    };
    let n = word_as_u64(w)?;
    if n > u64::from(u32::MAX) {
        return None;
    }
    Some((n as u32).to_be_bytes())
}

fn guard_selector_match(g: &Guard) -> Option<[u8; 4]> {
    if !g.truth {
        return None;
    }
    if let Val::Bin(BinOp::Eq, a, b) = &g.expr {
        if is_bytes4_arg(a) {
            return const_word_selector(b);
        }
        if is_bytes4_arg(b) {
            return const_word_selector(a);
        }
    }
    None
}

fn analyze_supports_interface(flow: &Flow) -> (Vec<[u8; 4]>, bool) {
    let mut ids = BTreeSet::new();
    let mut wildcard = false;
    for outcome in &flow.outcomes {
        let Some(ret) = &outcome.return_val else {
            continue;
        };
        if is_zero_const(ret) {
            continue;
        }
        let matched: Vec<[u8; 4]> = outcome
            .guards
            .iter()
            .filter_map(guard_selector_match)
            .collect();
        if matched.is_empty() {
            // Unconditional true accepts every id, including 0xffffffff.
            wildcard = true;
        } else {
            for id in matched {
                if id == [0xff, 0xff, 0xff, 0xff] {
                    wildcard = true;
                } else {
                    ids.insert(id);
                }
            }
        }
    }
    if wildcard {
        (Vec::new(), true)
    } else {
        (ids.into_iter().collect(), false)
    }
}

// ---------------------------------------------------------------------------
// Analyzer report and detectors
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Finding {
    code: String,
    severity: Severity,
    function: String,
    pc: usize,
    detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Extensions {
    erc5192: bool,
    erc4907: bool,
    erc721c: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AnalysisReport {
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    wildcard_supports_interface: bool,
    extensions: Extensions,
    supported_interfaces: Vec<String>,
    findings: Vec<Finding>,
}

fn hex4(sel: &[u8; 4]) -> String {
    format!("0x{:02x}{:02x}{:02x}{:02x}", sel[0], sel[1], sel[2], sel[3])
}

fn severity_count(findings: &[Finding], sev: Severity) -> usize {
    findings.iter().filter(|f| f.severity == sev).count()
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        (
            a.code.as_str(),
            a.severity,
            a.function.as_str(),
            a.pc,
            a.detail.as_str(),
        )
            .cmp(&(
                b.code.as_str(),
                b.severity,
                b.function.as_str(),
                b.pc,
                b.detail.as_str(),
            ))
    });
}

fn analyze(raw: &[u8]) -> AnalysisReport {
    let (exec, meta) = strip_metadata(raw);
    let metadata_stripped = meta.is_some();
    let insns = disassemble(exec);
    if insns.is_empty() {
        let mut report = AnalysisReport {
            raw_len: raw.len(),
            exec_len: exec.len(),
            metadata_stripped,
            wildcard_supports_interface: false,
            extensions: Extensions::default(),
            supported_interfaces: Vec::new(),
            findings: Vec::new(),
        };
        sort_findings(&mut report.findings);
        return report;
    }
    let cfg = Cfg::build(&insns);
    let reachable = cfg.reachable_from(0);
    let dispatcher = parse_dispatcher(&cfg, &insns);
    let event_topics = scan_event_topics(&cfg, &insns, &reachable);

    let (supported_ids, wildcard) = if let Some(&entry) = dispatcher.get(&SEL_SUPPORTS_INTERFACE) {
        let flow = explore_function(
            &cfg,
            &insns,
            entry,
            Some(SEL_SUPPORTS_INTERFACE),
            MAX_STATES_PER_FUNCTION,
        );
        analyze_supports_interface(&flow)
    } else {
        (Vec::new(), false)
    };

    let has_iface = |id: &[u8; 4]| !wildcard && supported_ids.contains(id);
    let has = |sel: &[u8; 4]| dispatcher.contains_key(sel);

    let erc5192 =
        has_iface(&IFACE_ERC5192) || has(&SEL_LOCKED) || event_topics.contains(&TOPIC_LOCKED);
    let erc4907 = has_iface(&IFACE_ERC4907)
        || (has(&SEL_SET_USER) && (has(&SEL_USER_OF) || has(&SEL_USER_EXPIRES)))
        || (has(&SEL_USER_OF) && has(&SEL_USER_EXPIRES));
    let erc721c = has(&SEL_GET_TRANSFER_VALIDATOR)
        || has(&SEL_SET_TRANSFER_VALIDATOR)
        || has(&SEL_VALIDATE_TRANSFER)
        || has(&SEL_APPLY_TRANSFER_POLICY);
    let extensions = Extensions {
        erc5192,
        erc4907,
        erc721c,
    };

    let transfer_selectors = [
        SEL_TRANSFER_FROM,
        SEL_SAFE_TRANSFER_FROM_3,
        SEL_SAFE_TRANSFER_FROM_4,
    ];
    let mut findings: Vec<Finding> = Vec::new();

    // ---- ERC-5192 SoulboundTransferLockBypass (Critical) -------------------
    if erc5192 {
        let mut lock_val: Option<Val> = None;
        if let Some(&entry) = dispatcher.get(&SEL_LOCKED) {
            let flow = explore_function(
                &cfg,
                &insns,
                entry,
                Some(SEL_LOCKED),
                MAX_STATES_PER_FUNCTION,
            );
            for outcome in &flow.outcomes {
                if let Some(ret) = &outcome.return_val
                    && is_sload_derived(ret)
                    && !is_zero_const(ret)
                {
                    lock_val = Some(ret.clone());
                    break;
                }
            }
            if lock_val.is_none() && flow.sloads.len() == 1 {
                lock_val = flow.sloads.iter().next().cloned();
            }
        }
        for sel in transfer_selectors {
            let Some(&entry) = dispatcher.get(&sel) else {
                continue;
            };
            let flow = explore_function(&cfg, &insns, entry, Some(sel), MAX_STATES_PER_FUNCTION);
            let mut offending: Option<usize> = None;
            'outer: for outcome in &flow.outcomes {
                for w in &outcome.writes {
                    if is_zero_const(&w.value) {
                        continue;
                    }
                    let guards = &outcome.guards[..w.guard_len];
                    if !proves_unlocked(guards, lock_val.as_ref()) {
                        offending = Some(w.pc);
                        break 'outer;
                    }
                }
            }
            if let Some(pc) = offending {
                findings.push(Finding {
                    code: "SoulboundTransferLockBypass".to_string(),
                    severity: Severity::Critical,
                    function: hex4(&sel),
                    pc,
                    detail: "transfer overload mutates ownership without a dominating lock-unlocked guard"
                        .to_string(),
                });
            }
        }
    }

    // ---- ERC-4907: expiry / setUser auth / clear-on-transfer ----------------
    let mut set_user_slots: BTreeSet<Val> = BTreeSet::new();
    let mut user_exprs: BTreeSet<Val> = BTreeSet::new();
    let mut user_slots: BTreeSet<Val> = BTreeSet::new();
    if erc4907 {
        if let Some(&entry) = dispatcher.get(&SEL_SET_USER) {
            let flow = explore_function(
                &cfg,
                &insns,
                entry,
                Some(SEL_SET_USER),
                MAX_STATES_PER_FUNCTION,
            );
            for outcome in &flow.outcomes {
                for w in &outcome.writes {
                    set_user_slots.insert(w.slot.clone());
                }
            }
            let mut offending: Option<(usize, &'static str)> = None;
            'auth: for outcome in &flow.outcomes {
                for w in &outcome.writes {
                    let guards = &outcome.guards[..w.guard_len];
                    if !proves_authorized(guards) {
                        offending = Some((
                            w.pc,
                            "setUser missing dominating owner/operator authorization",
                        ));
                        break 'auth;
                    }
                }
            }
            if let Some((pc, detail)) = offending {
                findings.push(Finding {
                    code: "RentableUserExpiryNotEnforced".to_string(),
                    severity: Severity::High,
                    function: hex4(&SEL_SET_USER),
                    pc,
                    detail: detail.to_string(),
                });
            }
        }
        if let Some(&entry) = dispatcher.get(&SEL_USER_OF) {
            let flow = explore_function(
                &cfg,
                &insns,
                entry,
                Some(SEL_USER_OF),
                MAX_STATES_PER_FUNCTION,
            );
            for outcome in &flow.outcomes {
                if let Some(ret) = &outcome.return_val
                    && !is_zero_const(ret)
                    && !matches!(ret, Val::Unknown(_))
                {
                    user_exprs.insert(ret.clone());
                    collect_base_sload_slots(ret, &mut user_slots);
                }
            }
            if user_slots.is_empty() {
                for sl in &flow.sloads {
                    if let Val::SLoad(slot) = sl {
                        user_slots.insert(slot.as_ref().clone());
                    }
                }
            }
            let mut missing = false;
            let mut inverted = false;
            let mut offending_pc = 0usize;
            for outcome in &flow.outcomes {
                let Some(ret) = &outcome.return_val else {
                    continue;
                };
                if is_zero_const(ret) {
                    continue;
                }
                if proves_expired(&outcome.guards) {
                    inverted = true;
                    offending_pc = 0;
                } else if !proves_fresh(&outcome.guards) {
                    missing = true;
                    offending_pc = 0;
                }
            }
            if missing || inverted {
                let detail = if inverted {
                    "userOf applies inverted timestamp expiry polarity"
                } else {
                    "userOf returns stored user without a timestamp expiry guard"
                };
                findings.push(Finding {
                    code: "RentableUserExpiryNotEnforced".to_string(),
                    severity: Severity::High,
                    function: hex4(&SEL_USER_OF),
                    pc: offending_pc,
                    detail: detail.to_string(),
                });
            }
        }
        if user_slots.is_empty() {
            user_slots.extend(set_user_slots.iter().cloned());
        }
        for sel in transfer_selectors {
            let Some(&entry) = dispatcher.get(&sel) else {
                continue;
            };
            let flow = explore_function(&cfg, &insns, entry, Some(sel), MAX_STATES_PER_FUNCTION);
            let mut offending_pc: Option<usize> = None;
            'clear: for outcome in &flow.outcomes {
                let ownership_writes: Vec<&Write> = outcome
                    .writes
                    .iter()
                    .filter(|w| !is_zero_const(&w.value))
                    .collect();
                if ownership_writes.is_empty() {
                    continue;
                }
                let has_clear = outcome
                    .writes
                    .iter()
                    .any(|w| is_zero_const(&w.value) && user_slots.contains(&w.slot));
                let guards = &outcome.guards;
                let no_active_rental = proves_no_active_rental(guards, &user_exprs, &user_slots);
                let self_transfer = proves_self_transfer(guards);
                if !has_clear && !no_active_rental && !self_transfer {
                    offending_pc = Some(ownership_writes[0].pc);
                    break 'clear;
                }
            }
            if let Some(pc) = offending_pc {
                findings.push(Finding {
                    code: "RentableUserNotClearedOnTransfer".to_string(),
                    severity: Severity::Medium,
                    function: hex4(&sel),
                    pc,
                    detail: "transfer mutates ownership without clearing a rental slot or guarding rented state"
                        .to_string(),
                });
            }
        }
    }

    // ---- ERC-721C TransferValidatorBypassOrUncheckedCall (High) ------------
    if erc721c {
        let mut validator_val: Option<Val> = None;
        if let Some(&entry) = dispatcher.get(&SEL_GET_TRANSFER_VALIDATOR) {
            let flow = explore_function(
                &cfg,
                &insns,
                entry,
                Some(SEL_GET_TRANSFER_VALIDATOR),
                MAX_STATES_PER_FUNCTION,
            );
            for outcome in &flow.outcomes {
                if let Some(ret) = &outcome.return_val
                    && is_sload_derived(ret)
                    && !is_zero_const(ret)
                {
                    validator_val = Some(ret.clone());
                    break;
                }
            }
            if validator_val.is_none() && flow.sloads.len() == 1 {
                validator_val = flow.sloads.iter().next().cloned();
            }
        }
        if let Some(&entry) = dispatcher.get(&SEL_SET_TRANSFER_VALIDATOR) {
            let flow = explore_function(
                &cfg,
                &insns,
                entry,
                Some(SEL_SET_TRANSFER_VALIDATOR),
                MAX_STATES_PER_FUNCTION,
            );
            let mut offending: Option<usize> = None;
            'setter: for outcome in &flow.outcomes {
                for w in &outcome.writes {
                    let guards = &outcome.guards[..w.guard_len];
                    if !proves_authorized(guards) {
                        offending = Some(w.pc);
                        break 'setter;
                    }
                }
            }
            if let Some(pc) = offending {
                findings.push(Finding {
                    code: "TransferValidatorBypassOrUncheckedCall".to_string(),
                    severity: Severity::High,
                    function: hex4(&SEL_SET_TRANSFER_VALIDATOR),
                    pc,
                    detail: "setTransferValidator lacks dominating admin authorization".to_string(),
                });
            }
        }
        for sel in transfer_selectors {
            let Some(&entry) = dispatcher.get(&sel) else {
                continue;
            };
            let flow = explore_function(&cfg, &insns, entry, Some(sel), MAX_STATES_PER_FUNCTION);
            let mut offending: Option<usize> = None;
            'val: for outcome in &flow.outcomes {
                for w in &outcome.writes {
                    if is_zero_const(&w.value) {
                        continue;
                    }
                    let guards = &outcome.guards[..w.guard_len];
                    let call_ok = proves_call_success(guards, SEL_VALIDATE_TRANSFER);
                    let zero_validator_skip = validator_val
                        .as_ref()
                        .is_some_and(|v| proves_value_zero(guards, v));
                    if !call_ok && !zero_validator_skip {
                        offending = Some(w.pc);
                        break 'val;
                    }
                }
            }
            if let Some(pc) = offending {
                let detail = if flow.called_selectors.contains(&SEL_VALIDATE_TRANSFER) {
                    "validateTransfer call does not dominate ownership write with a success check"
                } else {
                    "transfer overload skips validateTransfer external call"
                };
                findings.push(Finding {
                    code: "TransferValidatorBypassOrUncheckedCall".to_string(),
                    severity: Severity::High,
                    function: hex4(&sel),
                    pc,
                    detail: detail.to_string(),
                });
            }
        }
    }

    sort_findings(&mut findings);
    let mut supported_interfaces: Vec<String> = supported_ids.iter().map(hex4).collect();
    supported_interfaces.sort();
    AnalysisReport {
        raw_len: raw.len(),
        exec_len: exec.len(),
        metadata_stripped,
        wildcard_supports_interface: wildcard,
        extensions,
        supported_interfaces,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Deterministic, properly escaped JSON report
// ---------------------------------------------------------------------------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_report_json(report: &AnalysisReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"raw_len\": {},", report.raw_len);
    let _ = writeln!(out, "  \"exec_len\": {},", report.exec_len);
    let _ = writeln!(
        out,
        "  \"metadata_stripped\": {},",
        report.metadata_stripped
    );
    let _ = writeln!(
        out,
        "  \"wildcard_supports_interface\": {},",
        report.wildcard_supports_interface
    );
    out.push_str("  \"extensions\": {\n");
    let _ = writeln!(out, "    \"erc5192\": {},", report.extensions.erc5192);
    let _ = writeln!(out, "    \"erc4907\": {},", report.extensions.erc4907);
    let _ = writeln!(out, "    \"erc721c\": {}", report.extensions.erc721c);
    out.push_str("  },\n");
    out.push_str("  \"supported_interfaces\": [");
    for (i, id) in report.supported_interfaces.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(id));
    }
    out.push_str("],\n");
    out.push_str("  \"findings\": [");
    for (i, f) in report.findings.iter().enumerate() {
        if i == 0 {
            out.push('\n');
        } else {
            out.push_str(",\n");
        }
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"code\": {},", json_escape(&f.code));
        let _ = writeln!(
            out,
            "      \"severity\": {},",
            json_escape(f.severity.as_str())
        );
        let _ = writeln!(out, "      \"function\": {},", json_escape(&f.function));
        let _ = writeln!(out, "      \"pc\": {},", f.pc);
        let _ = writeln!(out, "      \"detail\": {}", json_escape(&f.detail));
        out.push_str("    }");
    }
    if !report.findings.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");
    let critical = severity_count(&report.findings, Severity::Critical);
    let high = severity_count(&report.findings, Severity::High);
    let medium = severity_count(&report.findings, Severity::Medium);
    let low = severity_count(&report.findings, Severity::Low);
    out.push_str("  \"summary\": {\n");
    let _ = writeln!(out, "    \"critical\": {critical},");
    let _ = writeln!(out, "    \"high\": {high},");
    let _ = writeln!(out, "    \"medium\": {medium},");
    let _ = writeln!(out, "    \"low\": {low},");
    let _ = writeln!(out, "    \"total\": {}", report.findings.len());
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

// ---------------------------------------------------------------------------
// Contract fixture builders
// ---------------------------------------------------------------------------

fn build_plain_erc721() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUPPORTS_INTERFACE, "plain_si"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
            (SEL_SAFE_TRANSFER_FROM_3, "t_safe3_entry"),
            (SEL_SAFE_TRANSFER_FROM_4, "t_safe4_entry"),
            (selector("ownerOf(uint256)"), "plain_ownerof"),
        ],
    );
    emit_supports_interface(&mut asm, "plain", &[IFACE_IERC165, IFACE_ERC721]);
    emit_owner_of_handler(&mut asm, "plain");
    for (prefix, opts) in [
        ("t_from", TransferOpts::default()),
        ("t_safe3", TransferOpts::default()),
        ("t_safe4", TransferOpts::default()),
    ] {
        emit_transfer_handler(&mut asm, prefix, opts);
    }
    asm.assemble()
}

fn build_soulbound(
    empty_transfers: bool,
    opts_from: TransferOpts,
    opts_safe3: TransferOpts,
    opts_safe4: TransferOpts,
    with_event: bool,
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUPPORTS_INTERFACE, "sb_si"),
            (SEL_LOCKED, "sb_locked"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
            (SEL_SAFE_TRANSFER_FROM_3, "t_safe3_entry"),
            (SEL_SAFE_TRANSFER_FROM_4, "t_safe4_entry"),
        ],
    );
    emit_supports_interface(
        &mut asm,
        "sb",
        &[IFACE_IERC165, IFACE_ERC721, IFACE_ERC5192],
    );
    emit_locked_handler(&mut asm, "sb", SLOT_LOCK, with_event);
    if empty_transfers {
        for prefix in ["t_from", "t_safe3", "t_safe4"] {
            let entry = format!("{prefix}_entry");
            let revert = format!("{prefix}_revert");
            asm.label(&entry);
            asm.op(0x50);
            asm.push_label(&revert);
            asm.op(0x56); // jump to revert
            asm.label(&revert);
            emit_revert0(&mut asm);
        }
    } else {
        emit_transfer_handler(&mut asm, "t_from", opts_from);
        emit_transfer_handler(&mut asm, "t_safe3", opts_safe3);
        emit_transfer_handler(&mut asm, "t_safe4", opts_safe4);
    }
    asm.assemble()
}

fn build_rentable(
    user_of_mode: UserOfMode,
    set_user_auth: SetUserAuth,
    opts_from: TransferOpts,
    opts_safe3: TransferOpts,
    opts_safe4: TransferOpts,
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUPPORTS_INTERFACE, "rt_si"),
            (SEL_SET_USER, "rt_setuser"),
            (SEL_USER_OF, "rt_userof"),
            (SEL_USER_EXPIRES, "rt_userexpires"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
            (SEL_SAFE_TRANSFER_FROM_3, "t_safe3_entry"),
            (SEL_SAFE_TRANSFER_FROM_4, "t_safe4_entry"),
            (selector("ownerOf(uint256)"), "rt_ownerof"),
        ],
    );
    emit_supports_interface(
        &mut asm,
        "rt",
        &[IFACE_IERC165, IFACE_ERC721, IFACE_ERC4907],
    );
    emit_set_user_handler(&mut asm, "rt", set_user_auth);
    emit_user_of_handler(&mut asm, "rt", user_of_mode);
    emit_expires_handler(&mut asm, "rt");
    emit_owner_of_handler(&mut asm, "rt");
    emit_transfer_handler(&mut asm, "t_from", opts_from);
    emit_transfer_handler(&mut asm, "t_safe3", opts_safe3);
    emit_transfer_handler(&mut asm, "t_safe4", opts_safe4);
    asm.assemble()
}

fn build_packed_rentable(
    user_of_mode: UserOfMode,
    set_user_auth: SetUserAuth,
    opts_from: TransferOpts,
    opts_safe3: TransferOpts,
    opts_safe4: TransferOpts,
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUPPORTS_INTERFACE, "pk_si"),
            (SEL_SET_USER, "pk_setuser"),
            (SEL_USER_OF, "pk_userof"),
            (SEL_USER_EXPIRES, "pk_userexpires"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
            (SEL_SAFE_TRANSFER_FROM_3, "t_safe3_entry"),
            (SEL_SAFE_TRANSFER_FROM_4, "t_safe4_entry"),
            (selector("ownerOf(uint256)"), "pk_ownerof"),
        ],
    );
    emit_supports_interface(
        &mut asm,
        "pk",
        &[IFACE_IERC165, IFACE_ERC721, IFACE_ERC4907],
    );
    emit_packed_set_user_handler(&mut asm, "pk", set_user_auth);
    emit_user_of_handler(&mut asm, "pk", user_of_mode);
    asm.label("pk_userexpires");
    asm.op(0x50);
    emit_packed_expires_expr(&mut asm);
    emit_return_word_from_stack(&mut asm);
    emit_owner_of_handler(&mut asm, "pk");
    emit_transfer_handler(&mut asm, "t_from", opts_from);
    emit_transfer_handler(&mut asm, "t_safe3", opts_safe3);
    emit_transfer_handler(&mut asm, "t_safe4", opts_safe4);
    asm.assemble()
}

fn build_transfer_validator(
    setter_auth: ValidatorSetterAuth,
    opts_from: TransferOpts,
    opts_safe3: TransferOpts,
    opts_safe4: TransferOpts,
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUPPORTS_INTERFACE, "tv_si"),
            (SEL_GET_TRANSFER_VALIDATOR, "tv_getvalidator"),
            (SEL_SET_TRANSFER_VALIDATOR, "tv_setvalidator"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
            (SEL_SAFE_TRANSFER_FROM_3, "t_safe3_entry"),
            (SEL_SAFE_TRANSFER_FROM_4, "t_safe4_entry"),
        ],
    );
    emit_supports_interface(&mut asm, "tv", &[IFACE_IERC165, IFACE_ERC721]);
    emit_get_validator_handler(&mut asm, "tv");
    emit_set_validator_handler(&mut asm, "tv", setter_auth);
    emit_transfer_handler(&mut asm, "t_from", opts_from);
    emit_transfer_handler(&mut asm, "t_safe3", opts_safe3);
    emit_transfer_handler(&mut asm, "t_safe4", opts_safe4);
    asm.assemble()
}

fn build_cbor_metadata() -> Vec<u8> {
    // CBOR map(1) { "ipfs": bytes(32) }, with digest containing fake selector bytes.
    let mut cbor = vec![0xa1, 0x64, b'i', b'p', b'f', b's', 0x58, 0x20];
    let mut digest = [0u8; 32];
    digest[0..4].copy_from_slice(&SEL_LOCKED);
    digest[4..8].copy_from_slice(&SEL_SET_USER);
    digest[8..12].copy_from_slice(&SEL_USER_OF);
    cbor.extend_from_slice(&digest);
    let mut out = cbor.clone();
    out.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    out
}

fn build_event_only_erc5192_unsafe() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_TRANSFER_FROM, "t_from_entry"),
            (selector("lockAll()"), "ev_only"),
        ],
    );
    asm.label("ev_only");
    asm.op(0x50);
    emit_event_topic(&mut asm, TOPIC_LOCKED);
    asm.op(0x00);
    emit_transfer_handler(&mut asm, "t_from", TransferOpts::default());
    asm.assemble()
}

fn build_large_adversarial() -> Vec<u8> {
    // ~24 KiB: clean ERC-5192 plus many dummy dispatcher selectors and unreachable
    // adversarial dead blocks. Analysis must stay bounded and under 1 second.
    let mut asm = Asm::new();
    let mut entries: Vec<([u8; 4], String)> = vec![
        (SEL_SUPPORTS_INTERFACE, "adv_si".to_string()),
        (SEL_LOCKED, "adv_locked".to_string()),
        (SEL_TRANSFER_FROM, "t_from_entry".to_string()),
        (SEL_SAFE_TRANSFER_FROM_3, "t_safe3_entry".to_string()),
        (SEL_SAFE_TRANSFER_FROM_4, "t_safe4_entry".to_string()),
    ];
    for i in 0..700u16 {
        let sel = [0xde, 0xad, (i >> 8) as u8, i as u8];
        let label = format!("dummy_{i}");
        entries.push((sel, label));
    }
    let entry_refs: Vec<([u8; 4], &str)> = entries.iter().map(|(s, l)| (*s, l.as_str())).collect();
    emit_dispatcher(&mut asm, &entry_refs);
    emit_supports_interface(
        &mut asm,
        "adv",
        &[IFACE_IERC165, IFACE_ERC721, IFACE_ERC5192],
    );
    emit_locked_handler(&mut asm, "adv", SLOT_LOCK, false);
    let clean = TransferOpts {
        lock_check: LockCheck::BeforeWrite,
        ..TransferOpts::default()
    };
    emit_transfer_handler(&mut asm, "t_from", clean);
    emit_transfer_handler(&mut asm, "t_safe3", clean);
    emit_transfer_handler(&mut asm, "t_safe4", clean);
    for i in 0..700u16 {
        let label = format!("dummy_{i}");
        asm.label(&label);
        asm.op(0x50);
        emit_revert0(&mut asm);
    }
    // Unreachable adversarial tail after STOP: repeated dead JUMPDEST/stack-noise
    // blocks and an infinite-looking loop that is never reachable from pc 0.
    asm.label("adv_dead_tail");
    asm.op(0x00); // STOP terminates reachable path
    let mut dead = Asm::new();
    dead.label("dead_loop");
    dead.op(0x5b);
    dead.push_u8(0x00);
    dead.op(0x80); // DUP1
    dead.op(0x01); // ADD
    dead.push_label("dead_loop");
    dead.op(0x56); // JUMP
    let dead_bytes = dead.assemble();
    let mut out = asm.assemble();
    out.extend_from_slice(&dead_bytes);
    let filler = [0x5b, 0x60, 0x00, 0x50, 0x60, 0x00, 0x01];
    while out.len() < 24 * 1024 {
        let remaining = 24 * 1024 - out.len();
        let take = remaining.min(filler.len());
        out.extend_from_slice(&filler[..take]);
    }
    // Ensure the last two bytes never look like CBOR metadata length.
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    out
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn has_finding(report: &AnalysisReport, code: &str, severity: Severity) -> bool {
    report
        .findings
        .iter()
        .any(|f| f.code == code && f.severity == severity)
}

fn finding_functions(report: &AnalysisReport, code: &str) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.code == code)
        .map(|f| f.function.clone())
        .collect()
}

fn clean_transfer_opts() -> TransferOpts {
    TransferOpts {
        lock_check: LockCheck::BeforeWrite,
        ..TransferOpts::default()
    }
}

fn clean_rentable_transfer_opts() -> TransferOpts {
    TransferOpts {
        rental_clear: RentalClear::Both,
        ..TransferOpts::default()
    }
}

fn clean_validator_transfer_opts() -> TransferOpts {
    TransferOpts {
        validate: ValidateMode::CheckedStatic,
        ..TransferOpts::default()
    }
}

// ---------------------------------------------------------------------------
// Tests: Keccak-256, selectors, interface ids, event topics
// ---------------------------------------------------------------------------

#[test]
fn keccak256_known_vectors() {
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex::encode(keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    assert_eq!(
        evm_re::keccak256_hex(b"hello evm-atlas"),
        format!("0x{}", hex::encode(keccak256(b"hello evm-atlas")))
    );
}

#[test]
fn selector_set_user_is_computed_correctly() {
    let sel = selector("setUser(uint256,address,uint64)");
    assert_eq!(sel, SEL_SET_USER);
    assert_eq!(hex4(&sel), "0xe030565e");
}

#[test]
fn selector_user_of_is_computed_correctly() {
    let sel = selector("userOf(uint256)");
    assert_eq!(sel, SEL_USER_OF);
    assert_eq!(hex4(&sel), "0xc2f1f14a");
}

#[test]
fn selector_user_expires_is_computed_correctly() {
    let sel = selector("userExpires(uint256)");
    assert_eq!(sel, SEL_USER_EXPIRES);
    assert_eq!(hex4(&sel), "0x8fc88c48");
}

#[test]
fn selector_locked_is_computed_correctly() {
    let sel = selector("locked(uint256)");
    assert_eq!(sel, SEL_LOCKED);
    assert_eq!(hex4(&sel), "0xb45a3c0e");
}

#[test]
fn selector_transfer_from_is_computed_correctly() {
    let sel = selector("transferFrom(address,address,uint256)");
    assert_eq!(sel, SEL_TRANSFER_FROM);
    assert_eq!(hex4(&sel), "0x23b872dd");
}

#[test]
fn selector_safe_transfer_from_three_arg_is_computed_correctly() {
    let sel = selector("safeTransferFrom(address,address,uint256)");
    assert_eq!(sel, SEL_SAFE_TRANSFER_FROM_3);
    assert_eq!(hex4(&sel), "0x42842e0e");
}

#[test]
fn selector_safe_transfer_from_four_arg_is_computed_correctly() {
    let sel = selector("safeTransferFrom(address,address,uint256,bytes)");
    assert_eq!(sel, SEL_SAFE_TRANSFER_FROM_4);
    assert_eq!(hex4(&sel), "0xb88d4fde");
}

#[test]
fn selector_get_transfer_validator_is_computed_correctly() {
    let sel = selector("getTransferValidator()");
    assert_eq!(sel, SEL_GET_TRANSFER_VALIDATOR);
    assert_eq!(hex4(&sel), "0x098144d4");
}

#[test]
fn selector_set_transfer_validator_is_computed_correctly() {
    let sel = selector("setTransferValidator(address)");
    assert_eq!(sel, SEL_SET_TRANSFER_VALIDATOR);
    assert_eq!(hex4(&sel), "0xa9fc664e");
}

#[test]
fn selector_validate_transfer_is_computed_correctly() {
    let sel = selector("validateTransfer(address,address,address,uint256)");
    assert_eq!(sel, SEL_VALIDATE_TRANSFER);
    assert_eq!(hex4(&sel), "0xcaee23ea");
}

#[test]
fn selector_supports_interface_and_erc165_interface_id() {
    let sel = selector("supportsInterface(bytes4)");
    assert_eq!(sel, SEL_SUPPORTS_INTERFACE);
    assert_eq!(hex4(&sel), "0x01ffc9a7");
    // IERC165 interface id is the supportsInterface selector itself (0x01ffc9a7),
    // not the commonly mistyped 0x01ffc9a5.
    assert_eq!(IFACE_IERC165, sel);
    assert_ne!(IFACE_IERC165, [0x01, 0xff, 0xc9, 0xa5]);
}

#[test]
fn erc165_interface_ids_are_xor_of_function_selectors() {
    let erc721_funcs = [
        "balanceOf(address)",
        "ownerOf(uint256)",
        "safeTransferFrom(address,address,uint256,bytes)",
        "safeTransferFrom(address,address,uint256)",
        "transferFrom(address,address,uint256)",
        "approve(address,uint256)",
        "getApproved(uint256)",
        "setApprovalForAll(address,bool)",
        "isApprovedForAll(address,address)",
    ];
    let mut xor = [0u8; 4];
    for f in erc721_funcs {
        let s = selector(f);
        for i in 0..4 {
            xor[i] ^= s[i];
        }
    }
    assert_eq!(xor, IFACE_ERC721);
    assert_eq!(hex4(&xor), "0x80ac58cd");

    let erc5192_funcs = ["locked(uint256)"];
    let mut xor5192 = [0u8; 4];
    for f in erc5192_funcs {
        let s = selector(f);
        for i in 0..4 {
            xor5192[i] ^= s[i];
        }
    }
    assert_eq!(xor5192, IFACE_ERC5192);
    assert_eq!(hex4(&xor5192), "0xb45a3c0e");

    let erc4907_funcs = [
        "setUser(uint256,address,uint64)",
        "userOf(uint256)",
        "userExpires(uint256)",
    ];
    let mut xor4907 = [0u8; 4];
    for f in erc4907_funcs {
        let s = selector(f);
        for i in 0..4 {
            xor4907[i] ^= s[i];
        }
    }
    assert_eq!(xor4907, IFACE_ERC4907);
    assert_eq!(hex4(&xor4907), "0xad092b5c");
}

#[test]
fn event_topics_are_computed_correctly() {
    assert_eq!(topic0("Locked(uint256)"), TOPIC_LOCKED);
    assert_eq!(topic0("Transfer(address,address,uint256)"), TOPIC_TRANSFER);
    assert_eq!(
        topic0("TransferValidatorUpdated(address,address)"),
        TOPIC_TRANSFER_VALIDATOR_UPDATED
    );
    assert_eq!(
        topic0("UpdateUser(uint256,address,uint64)"),
        TOPIC_UPDATE_USER
    );
    assert_eq!(
        hex::encode(TOPIC_LOCKED),
        "032bc66be43dbccb7487781d168eb7bda224628a3b2c3388bdf69b532a3a1611"
    );
    assert_eq!(
        hex::encode(TOPIC_TRANSFER),
        "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
}

#[test]
fn selector_apply_transfer_policy_is_computed_correctly() {
    let sel = selector("applyTransferPolicy()");
    assert_eq!(sel, SEL_APPLY_TRANSFER_POLICY);
    assert_eq!(hex4(&sel), "0x91683395");
}

// ---------------------------------------------------------------------------
// Tests: ERC-5192 SoulboundTransferLockBypass
// ---------------------------------------------------------------------------

#[test]
fn soulbound_pure_reverting_transfers_are_clean() {
    let code = build_soulbound(
        true,
        TransferOpts::default(),
        TransferOpts::default(),
        TransferOpts::default(),
        false,
    );
    let report = analyze(&code);
    assert!(report.extensions.erc5192);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn soulbound_dominating_lock_check_is_clean() {
    let clean = clean_transfer_opts();
    let code = build_soulbound(false, clean, clean, clean, true);
    let report = analyze(&code);
    assert!(report.extensions.erc5192);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn soulbound_transfer_from_missing_lock_check_is_critical() {
    let clean = clean_transfer_opts();
    let code = build_soulbound(false, TransferOpts::default(), clean, clean, false);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "SoulboundTransferLockBypass",
        Severity::Critical
    ));
    assert_eq!(
        finding_functions(&report, "SoulboundTransferLockBypass"),
        vec!["0x23b872dd".to_string()]
    );
}

#[test]
fn soulbound_partial_overload_safe_transfer_from_3_missing_lock() {
    let clean = clean_transfer_opts();
    let code = build_soulbound(false, clean, TransferOpts::default(), clean, false);
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "SoulboundTransferLockBypass"),
        vec!["0x42842e0e".to_string()]
    );
}

#[test]
fn soulbound_partial_overload_safe_transfer_from_4_missing_lock() {
    let clean = clean_transfer_opts();
    let code = build_soulbound(false, clean, clean, TransferOpts::default(), false);
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "SoulboundTransferLockBypass"),
        vec!["0xb88d4fde".to_string()]
    );
}

#[test]
fn soulbound_inverted_lock_polarity_is_critical() {
    let inverted = TransferOpts {
        lock_check: LockCheck::InvertedBeforeWrite,
        ..TransferOpts::default()
    };
    let code = build_soulbound(false, inverted, inverted, inverted, false);
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "SoulboundTransferLockBypass").len(),
        3
    );
}

#[test]
fn soulbound_lock_check_after_write_is_not_dominating() {
    let after = TransferOpts {
        lock_check: LockCheck::AfterWrite,
        ..TransferOpts::default()
    };
    let code = build_soulbound(false, after, after, after, false);
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "SoulboundTransferLockBypass").len(),
        3
    );
}

#[test]
fn soulbound_dead_block_fake_lock_check_does_not_spoof() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_LOCKED, "sb_locked"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
        ],
    );
    emit_locked_handler(&mut asm, "sb", SLOT_LOCK, false);
    emit_transfer_handler(&mut asm, "t_from", TransferOpts::default());
    // Dead block after STOP: unreachable fake lock check.
    asm.label("dead_fake_lock");
    asm.op(0x00);
    emit_sload_const(&mut asm, SLOT_LOCK);
    asm.op(0x15);
    asm.push_label("dead_cont");
    asm.op(0x57);
    asm.label("dead_cont");
    emit_revert0(&mut asm);
    let code = asm.assemble();
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "SoulboundTransferLockBypass",
        Severity::Critical
    ));
}

#[test]
fn soulbound_event_only_detection_flags_unsafe_transfer() {
    let code = build_event_only_erc5192_unsafe();
    let report = analyze(&code);
    assert!(report.extensions.erc5192);
    assert!(has_finding(
        &report,
        "SoulboundTransferLockBypass",
        Severity::Critical
    ));
}

#[test]
fn soulbound_lock_check_via_eq_zero_is_clean() {
    // Build a custom transfer that checks `locked[token] == 0` explicitly rather than
    // `ISZERO(SLOAD(lock))`.
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_LOCKED, "sb_locked"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
        ],
    );
    emit_locked_handler(&mut asm, "sb", SLOT_LOCK, false);
    asm.label("t_from_entry");
    asm.op(0x50);
    emit_sload_const(&mut asm, SLOT_LOCK);
    asm.push0();
    asm.op(0x14); // EQ(lock, 0)
    asm.op(0x15); // ISZERO -> lock != 0
    asm.push_label("t_rev");
    asm.op(0x57);
    emit_calldata_load(&mut asm, 0x24);
    emit_sstore_const(&mut asm, SLOT_OWNER);
    asm.op(0x00);
    asm.label("t_rev");
    emit_revert0(&mut asm);
    let report = analyze(&asm.assemble());
    assert!(report.extensions.erc5192);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn wildcard_interface_claim_does_not_trigger_erc5192() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUPPORTS_INTERFACE, "wc_si"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
        ],
    );
    emit_supports_interface(
        &mut asm,
        "wc",
        &[IFACE_IERC165, IFACE_ERC721, IFACE_ERC5192, [0xff; 4]],
    );
    emit_transfer_handler(&mut asm, "t_from", TransferOpts::default());
    let report = analyze(&asm.assemble());
    assert!(report.wildcard_supports_interface);
    assert!(!report.extensions.erc5192);
    assert!(report.supported_interfaces.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: ERC-4907 RentableUserExpiryNotEnforced + clear-on-transfer
// ---------------------------------------------------------------------------

#[test]
fn rentable_clean_control_has_zero_findings() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.extensions.erc4907);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_userof_missing_timestamp_check_is_high() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(
        UserOfMode::MissingCheck,
        SetUserAuth::OwnerEq,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
    assert!(
        finding_functions(&report, "RentableUserExpiryNotEnforced")
            .contains(&"0xc2f1f14a".to_string())
    );
}

#[test]
fn rentable_userof_inverted_timestamp_polarity_is_high() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(
        UserOfMode::InvertedLt,
        SetUserAuth::OwnerEq,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
}

#[test]
fn rentable_userof_computed_but_unused_comparison_is_high() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(
        UserOfMode::ComputedButUnused,
        SetUserAuth::OwnerEq,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
}

#[test]
fn rentable_userof_clean_strict_gt_is_clean() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(
        UserOfMode::CleanStrictGt,
        SetUserAuth::OwnerEq,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_set_user_missing_owner_auth_is_high() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::Missing, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
    assert!(
        finding_functions(&report, "RentableUserExpiryNotEnforced")
            .contains(&"0xe030565e".to_string())
    );
}

#[test]
fn rentable_set_user_inverted_auth_polarity_is_high() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::Inverted, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
}

#[test]
fn rentable_set_user_owner_or_operator_auth_is_clean() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(
        UserOfMode::Clean,
        SetUserAuth::OwnerOrOperator,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_set_user_auth_after_write_is_not_dominating() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::AfterWrite, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
}

#[test]
fn rentable_transfer_missing_rental_clear_is_medium() {
    let clean = clean_rentable_transfer_opts();
    let code = build_rentable(
        UserOfMode::Clean,
        SetUserAuth::OwnerEq,
        TransferOpts::default(),
        clean,
        clean,
    );
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserNotClearedOnTransfer",
        Severity::Medium
    ));
    assert_eq!(
        finding_functions(&report, "RentableUserNotClearedOnTransfer"),
        vec!["0x23b872dd".to_string()]
    );
}

#[test]
fn rentable_transfer_clear_only_user_slot_is_clean() {
    let opts = TransferOpts {
        rental_clear: RentalClear::UserSlot,
        ..TransferOpts::default()
    };
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_transfer_reverts_when_rented_is_clean() {
    let opts = TransferOpts {
        rented_revert: true,
        ..TransferOpts::default()
    };
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_transfer_clears_wrong_non_rental_slot_is_medium() {
    let opts = TransferOpts {
        rental_clear: RentalClear::WrongSlot,
        ..TransferOpts::default()
    };
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserNotClearedOnTransfer",
        Severity::Medium
    ));
}

#[test]
fn rentable_partial_overload_missing_clear_is_medium() {
    let clean = clean_rentable_transfer_opts();
    let code = build_rentable(
        UserOfMode::Clean,
        SetUserAuth::OwnerEq,
        clean,
        clean,
        TransferOpts::default(),
    );
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "RentableUserNotClearedOnTransfer"),
        vec!["0xb88d4fde".to_string()]
    );
}

#[test]
fn rentable_dead_block_fake_clear_does_not_spoof() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SET_USER, "rt_setuser"),
            (SEL_USER_OF, "rt_userof"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
        ],
    );
    emit_set_user_handler(&mut asm, "rt", SetUserAuth::OwnerEq);
    emit_user_of_handler(&mut asm, "rt", UserOfMode::Clean);
    emit_transfer_handler(&mut asm, "t_from", TransferOpts::default());
    // Dead fake clear after STOP.
    asm.label("dead_clear");
    asm.op(0x00);
    asm.push0();
    emit_sstore_const(&mut asm, SLOT_USER);
    asm.push0();
    emit_sstore_const(&mut asm, SLOT_EXPIRES);
    let report = analyze(&asm.assemble());
    assert!(has_finding(
        &report,
        "RentableUserNotClearedOnTransfer",
        Severity::Medium
    ));
}

// ---------------------------------------------------------------------------
// Tests: ERC-721C TransferValidatorBypassOrUncheckedCall
// ---------------------------------------------------------------------------

#[test]
fn erc721c_clean_control_has_zero_findings() {
    let opts = clean_validator_transfer_opts();
    let code = build_transfer_validator(ValidatorSetterAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.extensions.erc721c);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc721c_set_validator_missing_auth_is_high() {
    let opts = clean_validator_transfer_opts();
    let code = build_transfer_validator(ValidatorSetterAuth::Missing, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "TransferValidatorBypassOrUncheckedCall",
        Severity::High
    ));
    assert!(
        finding_functions(&report, "TransferValidatorBypassOrUncheckedCall")
            .contains(&"0xa9fc664e".to_string())
    );
}

#[test]
fn erc721c_set_validator_inverted_auth_is_high() {
    let opts = clean_validator_transfer_opts();
    let code = build_transfer_validator(ValidatorSetterAuth::Inverted, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "TransferValidatorBypassOrUncheckedCall",
        Severity::High
    ));
}

#[test]
fn erc721c_set_validator_auth_after_write_is_not_dominating() {
    let opts = clean_validator_transfer_opts();
    let code = build_transfer_validator(ValidatorSetterAuth::AfterWrite, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "TransferValidatorBypassOrUncheckedCall",
        Severity::High
    ));
}

#[test]
fn erc721c_transfer_skips_validation_is_high() {
    let clean = clean_validator_transfer_opts();
    let code = build_transfer_validator(
        ValidatorSetterAuth::OwnerEq,
        TransferOpts::default(),
        clean,
        clean,
    );
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "TransferValidatorBypassOrUncheckedCall"),
        vec!["0x23b872dd".to_string()]
    );
}

#[test]
fn erc721c_partial_overload_skips_validation_safe3_is_high() {
    let clean = clean_validator_transfer_opts();
    let code = build_transfer_validator(
        ValidatorSetterAuth::OwnerEq,
        clean,
        TransferOpts::default(),
        clean,
    );
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "TransferValidatorBypassOrUncheckedCall"),
        vec!["0x42842e0e".to_string()]
    );
}

#[test]
fn erc721c_partial_overload_skips_validation_safe4_is_high() {
    let clean = clean_validator_transfer_opts();
    let code = build_transfer_validator(
        ValidatorSetterAuth::OwnerEq,
        clean,
        clean,
        TransferOpts::default(),
    );
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "TransferValidatorBypassOrUncheckedCall"),
        vec!["0xb88d4fde".to_string()]
    );
}

#[test]
fn erc721c_unchecked_staticcall_result_is_high() {
    let opts = TransferOpts {
        validate: ValidateMode::UncheckedStatic,
        ..TransferOpts::default()
    };
    let code = build_transfer_validator(ValidatorSetterAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    let matches: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == "TransferValidatorBypassOrUncheckedCall")
        .collect();
    assert_eq!(matches.len(), 3);
    assert!(matches.iter().all(|f| f.detail.contains("success check")));
}

#[test]
fn erc721c_validation_after_ownership_write_is_not_dominating() {
    let opts = TransferOpts {
        validate: ValidateMode::AfterWriteStatic,
        ..TransferOpts::default()
    };
    let code = build_transfer_validator(ValidatorSetterAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    let matches: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == "TransferValidatorBypassOrUncheckedCall")
        .collect();
    assert_eq!(matches.len(), 3);
}

#[test]
fn erc721c_checked_call_opcode_is_clean() {
    let opts = TransferOpts {
        validate: ValidateMode::CheckedCall,
        ..TransferOpts::default()
    };
    let code = build_transfer_validator(ValidatorSetterAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: plain control, anti-spoofing, report determinism/escaping, latency
// ---------------------------------------------------------------------------

#[test]
fn plain_erc721_without_extensions_is_clean() {
    let report = analyze(&build_plain_erc721());
    assert!(!report.extensions.erc5192);
    assert!(!report.extensions.erc4907);
    assert!(!report.extensions.erc721c);
    assert!(!report.wildcard_supports_interface);
    assert_eq!(
        report.supported_interfaces,
        vec!["0x01ffc9a7".to_string(), "0x80ac58cd".to_string()]
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn dead_block_fake_extensions_do_not_classify_or_flag() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUPPORTS_INTERFACE, "df_si"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
        ],
    );
    emit_supports_interface(&mut asm, "df", &[IFACE_IERC165, IFACE_ERC721]);
    emit_transfer_handler(&mut asm, "t_from", TransferOpts::default());
    // Unreachable dead blocks containing fake extension selectors and Locked event.
    asm.label("dead_extensions");
    asm.push4(SEL_LOCKED);
    asm.op(0x50);
    asm.push4(SEL_SET_USER);
    asm.op(0x50);
    asm.push4(SEL_USER_OF);
    asm.op(0x50);
    asm.push4(SEL_VALIDATE_TRANSFER);
    asm.op(0x50);
    emit_event_topic(&mut asm, TOPIC_LOCKED);
    emit_revert0(&mut asm);
    let report = analyze(&asm.assemble());
    assert!(!report.extensions.erc5192);
    assert!(!report.extensions.erc4907);
    assert!(!report.extensions.erc721c);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cbor_metadata_is_stripped_and_cannot_spoof_selectors() {
    let base = build_plain_erc721();
    let mut with_meta = base.clone();
    with_meta.extend_from_slice(&build_cbor_metadata());
    let report = analyze(&with_meta);
    assert!(report.metadata_stripped);
    assert!(report.exec_len < report.raw_len);
    assert_eq!(report.exec_len, base.len());
    assert!(!report.extensions.erc5192);
    assert!(!report.extensions.erc4907);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn wildcard_supports_interface_is_rejected_without_extension_selectors() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUPPORTS_INTERFACE, "wild_si"),
            (SEL_TRANSFER_FROM, "t_from_entry"),
        ],
    );
    emit_supports_interface(
        &mut asm,
        "wild",
        &[IFACE_IERC165, IFACE_ERC721, IFACE_ERC4907, [0xff; 4]],
    );
    emit_transfer_handler(&mut asm, "t_from", TransferOpts::default());
    let report = analyze(&asm.assemble());
    assert!(report.wildcard_supports_interface);
    assert!(!report.extensions.erc4907);
    assert!(report.supported_interfaces.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn analysis_report_is_deterministic() {
    let opts = TransferOpts::default();
    let code = build_soulbound(false, opts, opts, opts, true);
    let first = render_report_json(&analyze(&code));
    for _ in 0..12 {
        let again = render_report_json(&analyze(&code));
        assert_eq!(first, again);
    }
}

#[test]
fn json_report_is_valid_and_properly_escaped() {
    let report = AnalysisReport {
        raw_len: 42,
        exec_len: 40,
        metadata_stripped: false,
        wildcard_supports_interface: false,
        extensions: Extensions {
            erc5192: true,
            erc4907: false,
            erc721c: false,
        },
        supported_interfaces: vec!["0xb45a3c0e".to_string()],
        findings: vec![Finding {
            code: "Demo".to_string(),
            severity: Severity::High,
            function: "0x23b872dd".to_string(),
            pc: 7,
            detail: "quote\" backslash\\ newline\n tab\t ctrl\u{01} slash/".to_string(),
        }],
    };
    let json = render_report_json(&report);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["raw_len"], 42);
    assert_eq!(parsed["extensions"]["erc5192"], true);
    assert_eq!(parsed["findings"][0]["severity"], "high");
    assert_eq!(
        parsed["findings"][0]["detail"],
        "quote\" backslash\\ newline\n tab\t ctrl\u{01} slash/"
    );
    assert_eq!(parsed["summary"]["high"], 1);
    assert_eq!(parsed["summary"]["total"], 1);
    assert!(json.contains("\\\""));
    assert!(json.contains("\\\\"));
    assert!(json.contains("\\n"));
    assert!(json.contains("\\u0001"));
}

#[test]
fn json_report_findings_are_sorted_deterministically() {
    let mut a = build_soulbound(
        false,
        TransferOpts::default(),
        TransferOpts::default(),
        TransferOpts::default(),
        false,
    );
    assert!(!a.is_empty());
    let report = analyze(&a);
    let mut sorted = report.findings.clone();
    sort_findings(&mut sorted);
    assert_eq!(report.findings, sorted);
    let json = render_report_json(&report);
    assert!(json.contains("SoulboundTransferLockBypass"));
    assert!(json.contains("\"critical\": 3"));
    // Mutate input bytes slightly to ensure no cross-run state leaks determinism.
    a.push(0x00);
    let again = render_report_json(&analyze(&a));
    assert!(again.contains("SoulboundTransferLockBypass"));
}

#[test]
fn adversarial_24kib_bytecode_analyzes_under_one_second() {
    let code = build_large_adversarial();
    assert!(code.len() >= 24 * 1024, "len was {}", code.len());
    let start = Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "analysis took {:?} for {} bytes",
        elapsed,
        code.len()
    );
    assert!(report.extensions.erc5192);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn adversarial_24kib_report_is_deterministic() {
    let code = build_large_adversarial();
    let a = render_report_json(&analyze(&code));
    let b = render_report_json(&analyze(&code));
    assert_eq!(a, b);
}

#[test]
fn report_json_contains_summary_counts_for_mixed_findings() {
    // A soulbound contract with an inverted lock check on every transfer overload.
    let inverted = TransferOpts {
        lock_check: LockCheck::InvertedBeforeWrite,
        ..TransferOpts::default()
    };
    let code = build_soulbound(false, inverted, inverted, inverted, false);
    let report = analyze(&code);
    let json = render_report_json(&report);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["summary"]["critical"], 3);
    assert_eq!(parsed["summary"]["total"], 3);
    assert_eq!(parsed["extensions"]["erc5192"], true);
    assert_eq!(parsed["wildcard_supports_interface"], false);
}

#[test]
fn empty_bytecode_produces_clean_deterministic_report() {
    let report = analyze(&[]);
    assert_eq!(report.raw_len, 0);
    assert_eq!(report.exec_len, 0);
    assert!(!report.metadata_stripped);
    assert!(report.findings.is_empty());
    let json = render_report_json(&report);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["summary"]["total"], 0);
}

// ---------------------------------------------------------------------------
// Red-team regression tests: packed storage, mapping order, polarity,
// conditional clears, auth variants, decoy calls, JSON escaping
// ---------------------------------------------------------------------------

fn build_packed_lock_soulbound(lock_shift: u8, check_shift: u8, invert: bool) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[(SEL_LOCKED, "sb_locked"), (SEL_TRANSFER_FROM, "t_entry")],
    );
    asm.label("sb_locked");
    asm.op(0x50);
    emit_packed_lock_expr(&mut asm, lock_shift);
    emit_return_word_from_stack(&mut asm);
    asm.label("t_entry");
    asm.op(0x50);
    emit_packed_lock_expr(&mut asm, check_shift);
    if invert {
        asm.op(0x15); // inverted: revert when unlocked
    }
    asm.push_label("t_rev");
    asm.op(0x57);
    emit_calldata_load(&mut asm, 0x24);
    emit_sstore_const(&mut asm, SLOT_OWNER);
    asm.op(0x00);
    asm.label("t_rev");
    emit_revert0(&mut asm);
    asm.assemble()
}

fn build_vyper_lock_mapping_soulbound(consistent: bool) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[(SEL_LOCKED, "sb_locked"), (SEL_TRANSFER_FROM, "t_entry")],
    );
    asm.label("sb_locked");
    asm.op(0x50);
    emit_mapping_sload_vyper(&mut asm, SLOT_LOCK_MAP, 4);
    emit_return_word_from_stack(&mut asm);
    asm.label("t_entry");
    asm.op(0x50);
    if consistent {
        emit_mapping_sload_vyper(&mut asm, SLOT_LOCK_MAP, 68);
    } else {
        emit_mapping_sload_solidity(&mut asm, SLOT_LOCK_MAP, 68);
    }
    asm.push_label("t_rev");
    asm.op(0x57);
    emit_calldata_load(&mut asm, 0x24);
    emit_sstore_const(&mut asm, SLOT_OWNER);
    asm.op(0x00);
    asm.label("t_rev");
    emit_revert0(&mut asm);
    asm.assemble()
}

fn packed_rentable_clear_opts() -> TransferOpts {
    TransferOpts {
        rental_clear: RentalClear::UserSlot,
        ..TransferOpts::default()
    }
}

#[test]
fn soulbound_packed_lock_bit_clean_check_is_clean() {
    let report = analyze(&build_packed_lock_soulbound(8, 8, false));
    assert!(report.extensions.erc5192);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn soulbound_packed_lock_wrong_bit_check_is_critical() {
    let report = analyze(&build_packed_lock_soulbound(8, 0, false));
    assert!(report.extensions.erc5192);
    assert_eq!(
        finding_functions(&report, "SoulboundTransferLockBypass"),
        vec!["0x23b872dd".to_string()]
    );
}

#[test]
fn soulbound_packed_lock_inverted_polarity_is_critical() {
    let report = analyze(&build_packed_lock_soulbound(8, 8, true));
    assert!(report.extensions.erc5192);
    assert!(has_finding(
        &report,
        "SoulboundTransferLockBypass",
        Severity::Critical
    ));
}

#[test]
fn soulbound_vyper_mapping_order_consistent_is_clean() {
    let report = analyze(&build_vyper_lock_mapping_soulbound(true));
    assert!(report.extensions.erc5192);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn soulbound_vyper_mapping_order_mismatch_is_critical() {
    let report = analyze(&build_vyper_lock_mapping_soulbound(false));
    assert!(report.extensions.erc5192);
    assert_eq!(
        finding_functions(&report, "SoulboundTransferLockBypass"),
        vec!["0x23b872dd".to_string()]
    );
}

#[test]
fn soulbound_partial_overload_mixed_after_write_safe4_only() {
    let clean = clean_transfer_opts();
    let after = TransferOpts {
        lock_check: LockCheck::AfterWrite,
        ..TransferOpts::default()
    };
    let code = build_soulbound(false, clean, clean, after, false);
    let report = analyze(&code);
    assert_eq!(
        finding_functions(&report, "SoulboundTransferLockBypass"),
        vec!["0xb88d4fde".to_string()]
    );
}

#[test]
fn rentable_packed_userinfo_clean_control_has_zero_findings() {
    let opts = packed_rentable_clear_opts();
    let code = build_packed_rentable(
        UserOfMode::PackedCleanLt,
        SetUserAuth::OwnerEq,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(report.extensions.erc4907);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_packed_expiry_all_valid_polarities_are_clean() {
    let modes = [
        UserOfMode::PackedCleanLt,
        UserOfMode::PackedCleanGt,
        UserOfMode::PackedCleanLtTimestampExpires,
        UserOfMode::PackedCleanIszeroGtTimestampExpires,
    ];
    for mode in modes {
        let opts = packed_rentable_clear_opts();
        let code = build_packed_rentable(mode, SetUserAuth::OwnerEq, opts, opts, opts);
        let report = analyze(&code);
        assert!(
            report.findings.is_empty(),
            "{mode:?}: {:?}",
            report.findings
        );
    }
}

#[test]
fn rentable_packed_inverted_expiry_polarity_is_high() {
    let opts = packed_rentable_clear_opts();
    let code = build_packed_rentable(
        UserOfMode::PackedInvertedLt,
        SetUserAuth::OwnerEq,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
    assert!(
        finding_functions(&report, "RentableUserExpiryNotEnforced")
            .contains(&"0xc2f1f14a".to_string())
    );
}

#[test]
fn rentable_packed_missing_expiry_check_is_high() {
    let opts = packed_rentable_clear_opts();
    let code = build_packed_rentable(
        UserOfMode::PackedMissing,
        SetUserAuth::OwnerEq,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
}

#[test]
fn rentable_packed_reverting_while_rented_masked_user_is_clean() {
    let opts = TransferOpts {
        rented_revert: true,
        rented_revert_masked_user: true,
        ..TransferOpts::default()
    };
    let code = build_packed_rentable(
        UserOfMode::PackedCleanLt,
        SetUserAuth::OwnerEq,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_set_user_origin_phishing_is_high() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OriginEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserExpiryNotEnforced",
        Severity::High
    ));
    assert_eq!(
        finding_functions(&report, "RentableUserExpiryNotEnforced"),
        vec!["0xe030565e".to_string()]
    );
}

#[test]
fn rentable_set_user_vyper_mapping_auth_is_clean() {
    let opts = packed_rentable_clear_opts();
    let code = build_packed_rentable(
        UserOfMode::PackedCleanLt,
        SetUserAuth::OwnerVyperMapping,
        opts,
        opts,
        opts,
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_set_user_owner_const_auth_is_clean() {
    let opts = clean_rentable_transfer_opts();
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerConst, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_transfer_clears_only_expiry_slot_is_medium() {
    let opts = TransferOpts {
        rental_clear: RentalClear::ExpiresSlot,
        ..TransferOpts::default()
    };
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserNotClearedOnTransfer",
        Severity::Medium
    ));
    assert!(
        finding_functions(&report, "RentableUserNotClearedOnTransfer")
            .contains(&"0x23b872dd".to_string())
    );
}

#[test]
fn rentable_transfer_push0_clear_is_clean() {
    let opts = TransferOpts {
        rental_clear: RentalClear::Both,
        ..TransferOpts::default()
    };
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerEq, opts, opts, opts);
    assert!(
        code.windows(4).any(|w| w == [0x5f, 0x60, SLOT_USER, 0x55]),
        "expected PUSH0 + PUSH1 slot + SSTORE clear sequence"
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_transfer_conditional_from_ne_to_clear_is_clean() {
    let opts = TransferOpts {
        rental_clear: RentalClear::Conditional,
        ..TransferOpts::default()
    };
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rentable_transfer_inverted_conditional_clear_is_medium() {
    let opts = TransferOpts {
        rental_clear: RentalClear::InvertedConditional,
        ..TransferOpts::default()
    };
    let code = build_rentable(UserOfMode::Clean, SetUserAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "RentableUserNotClearedOnTransfer",
        Severity::Medium
    ));
    assert_eq!(
        finding_functions(&report, "RentableUserNotClearedOnTransfer").len(),
        3
    );
}

#[test]
fn erc721c_checked_if_validator_nonzero_is_clean() {
    let opts = TransferOpts {
        validate: ValidateMode::CheckedStaticIfNonzero,
        ..TransferOpts::default()
    };
    let code = build_transfer_validator(ValidatorSetterAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.extensions.erc721c);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc721c_inverted_call_status_polarity_is_high() {
    let opts = TransferOpts {
        validate: ValidateMode::InvertedStatusStatic,
        ..TransferOpts::default()
    };
    let code = build_transfer_validator(ValidatorSetterAuth::OwnerEq, opts, opts, opts);
    let report = analyze(&code);
    let matches: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == "TransferValidatorBypassOrUncheckedCall")
        .collect();
    assert_eq!(matches.len(), 3);
    assert!(matches.iter().all(|f| f.detail.contains("success check")));
}

#[test]
fn erc721c_set_validator_origin_phishing_is_high() {
    let opts = clean_validator_transfer_opts();
    let code = build_transfer_validator(ValidatorSetterAuth::OriginEq, opts, opts, opts);
    let report = analyze(&code);
    assert!(has_finding(
        &report,
        "TransferValidatorBypassOrUncheckedCall",
        Severity::High
    ));
    assert_eq!(
        finding_functions(&report, "TransferValidatorBypassOrUncheckedCall"),
        vec!["0xa9fc664e".to_string()]
    );
}

#[test]
fn erc721c_set_validator_const_leading_zero_auth_is_clean() {
    let opts = clean_validator_transfer_opts();
    let code = build_transfer_validator(ValidatorSetterAuth::OwnerConst, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc721c_set_validator_solidity_role_mapping_is_clean() {
    let opts = clean_validator_transfer_opts();
    let code = build_transfer_validator(ValidatorSetterAuth::RoleMappingSolidity, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc721c_set_validator_vyper_role_mapping_is_clean() {
    let opts = clean_validator_transfer_opts();
    let code = build_transfer_validator(ValidatorSetterAuth::RoleMappingVyper, opts, opts, opts);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc721c_constant_false_decoy_validate_call_is_high() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_GET_TRANSFER_VALIDATOR, "tv_getvalidator"),
            (SEL_SET_TRANSFER_VALIDATOR, "tv_setvalidator"),
            (SEL_TRANSFER_FROM, "t_entry"),
        ],
    );
    emit_get_validator_handler(&mut asm, "tv");
    emit_set_validator_handler(&mut asm, "tv", ValidatorSetterAuth::OwnerEq);
    asm.label("t_entry");
    asm.op(0x50);
    asm.push0(); // constant false branch
    asm.push_label("decoy");
    asm.op(0x57);
    emit_calldata_load(&mut asm, 0x24);
    emit_sstore_const(&mut asm, SLOT_OWNER);
    asm.op(0x00);
    asm.label("decoy");
    emit_validate_call(&mut asm, false, true, "t_rev", false);
    asm.op(0x00);
    asm.label("t_rev");
    emit_revert0(&mut asm);
    let report = analyze(&asm.assemble());
    let matches: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == "TransferValidatorBypassOrUncheckedCall")
        .collect();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].function, "0x23b872dd");
    assert!(matches[0].detail.contains("skips validateTransfer"));
}

#[test]
fn json_escape_handles_all_c0_controls_and_unicode() {
    let controls: String = (0u8..0x20).map(|b| b as char).collect();
    let detail = format!("{controls}\"\\/ caf\u{00e9} \u{1f600}");
    let report = AnalysisReport {
        raw_len: 1,
        exec_len: 1,
        metadata_stripped: false,
        wildcard_supports_interface: false,
        extensions: Extensions::default(),
        supported_interfaces: Vec::new(),
        findings: vec![Finding {
            code: "Ctl".to_string(),
            severity: Severity::Low,
            function: "0x00000000".to_string(),
            pc: 0,
            detail: detail.clone(),
        }],
    };
    let json = render_report_json(&report);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["findings"][0]["detail"], detail);
    assert!(json.contains("\\u0000"));
    assert!(json.contains("\\u001f"));
    assert!(json.contains("\\b"));
    assert!(json.contains("\\f"));
}

#[test]
fn rentable_userof_all_valid_timestamp_polarities_are_clean() {
    let modes = [
        UserOfMode::Clean,
        UserOfMode::CleanStrictGt,
        UserOfMode::CleanLtTimestampExpires,
        UserOfMode::CleanIszeroGtTimestampExpires,
    ];
    for mode in modes {
        let opts = clean_rentable_transfer_opts();
        let code = build_rentable(mode, SetUserAuth::OwnerEq, opts, opts, opts);
        let report = analyze(&code);
        assert!(
            report.findings.is_empty(),
            "{mode:?}: {:?}",
            report.findings
        );
    }
}
