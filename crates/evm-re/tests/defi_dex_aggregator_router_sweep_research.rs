//! Standalone Stage-3 DEX aggregator & swap-router security research analyzer.
//!
//! The file is intentionally self-contained: it implements its own Keccak-256,
//! selector table, bytecode assembler fixtures, reachable-CFG symbolic/dataflow
//! guard analysis, four security detectors, and a deterministic JSON report.
//! It only uses public `evm-re` decoding/metadata/CFG primitives and never calls
//! the full `evm_re::analyze` pipeline on adversarial bytecode.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 and 4-byte selector verification
// ---------------------------------------------------------------------------

const KECCAK_ROUND_CONSTANTS: [u64; 24] = [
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

fn keccak_f1600(a: &mut [u64; 25]) {
    for &rc in &KECCAK_ROUND_CONSTANTS {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = a[x + 5 * y].rotate_left(KECCAK_RHO[x][y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                let i = x + 5 * y;
                a[i] = b[i] ^ ((!b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0x00);
    }
    let last = padded.len() - 1;
    padded[last] |= 0x80;

    let mut state = [0u64; 25];
    for block in padded.chunks_exact(RATE) {
        for (lane, chunk) in block.chunks_exact(8).enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(chunk);
            state[lane] ^= u64::from_le_bytes(bytes);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for (lane, chunk) in out.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[lane].to_le_bytes());
    }
    out
}

fn selector(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn hex4(bytes: [u8; 4]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const SIG_SWEEP_TOKEN: &str = "sweepToken(address,uint256,address)";
const SIG_REFUND_ETH: &str = "refundETH()";
const SIG_UNWRAP_WETH9: &str = "unwrapWETH9(uint256,address)";
const SIG_RESCUE_FUNDS: &str = "rescueFunds(address,address,uint256)";
const SIG_SWAP_EXACT_TOKENS_FOR_TOKENS: &str =
    "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)";
const SIG_EXACT_INPUT_SINGLE: &str =
    "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))";
const SIG_TRANSFER_FROM: &str = "transferFrom(address,address,uint256)";
const SIG_APPROVE: &str = "approve(address,uint256)";
const SIG_TRANSFER: &str = "transfer(address,uint256)";
const SIG_BALANCE_OF: &str = "balanceOf(address)";
const SIG_PERMIT: &str = "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)";
const SIG_SWAP: &str = "swap(address,address,uint256,uint256,address)";
const SIG_EXECUTE: &str = "execute(address,bytes)";
const SIG_UNOSWAP: &str = "unoswap(address,uint256,uint256,uint256[])";
const SIG_MULTI_SWAP: &str = "multiSwap(address,uint256,bytes)";
const SIG_QUOTE: &str = "quote(address,address,uint256)";
const SIG_GET_AMOUNTS_OUT: &str = "getAmountsOut(uint256,address[])";
const SIG_GET_AMOUNTS_IN: &str = "getAmountsIn(uint256,address[])";

#[derive(Clone, Debug)]
struct SelectorSet {
    sweep_token: [u8; 4],
    refund_eth: [u8; 4],
    unwrap_weth9: [u8; 4],
    rescue_funds: [u8; 4],
    swap_exact_tokens_for_tokens: [u8; 4],
    exact_input_single: [u8; 4],
    transfer_from: [u8; 4],
    approve: [u8; 4],
    transfer: [u8; 4],
    balance_of: [u8; 4],
    permit: [u8; 4],
    swap: [u8; 4],
    execute: [u8; 4],
    unoswap: [u8; 4],
    multi_swap: [u8; 4],
    quote: [u8; 4],
    get_amounts_out: [u8; 4],
    get_amounts_in: [u8; 4],
}

impl SelectorSet {
    fn new() -> Self {
        Self {
            sweep_token: selector(SIG_SWEEP_TOKEN),
            refund_eth: selector(SIG_REFUND_ETH),
            unwrap_weth9: selector(SIG_UNWRAP_WETH9),
            rescue_funds: selector(SIG_RESCUE_FUNDS),
            swap_exact_tokens_for_tokens: selector(SIG_SWAP_EXACT_TOKENS_FOR_TOKENS),
            exact_input_single: selector(SIG_EXACT_INPUT_SINGLE),
            transfer_from: selector(SIG_TRANSFER_FROM),
            approve: selector(SIG_APPROVE),
            transfer: selector(SIG_TRANSFER),
            balance_of: selector(SIG_BALANCE_OF),
            permit: selector(SIG_PERMIT),
            swap: selector(SIG_SWAP),
            execute: selector(SIG_EXECUTE),
            unoswap: selector(SIG_UNOSWAP),
            multi_swap: selector(SIG_MULTI_SWAP),
            quote: selector(SIG_QUOTE),
            get_amounts_out: selector(SIG_GET_AMOUNTS_OUT),
            get_amounts_in: selector(SIG_GET_AMOUNTS_IN),
        }
    }

    fn dangerous_selectors(&self) -> BTreeSet<[u8; 4]> {
        [self.transfer_from, self.approve, self.permit]
            .into_iter()
            .collect()
    }

    fn classify(&self, sel: [u8; 4]) -> (String, FunctionKind) {
        if sel == self.swap_exact_tokens_for_tokens {
            ("swapExactTokensForTokens".into(), FunctionKind::Swap)
        } else if sel == self.exact_input_single {
            ("exactInputSingle".into(), FunctionKind::Swap)
        } else if sel == self.swap {
            ("swap".into(), FunctionKind::Swap)
        } else if sel == self.execute {
            ("execute".into(), FunctionKind::Swap)
        } else if sel == self.unoswap {
            ("unoswap".into(), FunctionKind::Swap)
        } else if sel == self.multi_swap {
            ("multiSwap".into(), FunctionKind::Swap)
        } else if sel == self.sweep_token {
            ("sweepToken".into(), FunctionKind::Sweep)
        } else if sel == self.refund_eth {
            ("refundETH".into(), FunctionKind::Sweep)
        } else if sel == self.unwrap_weth9 {
            ("unwrapWETH9".into(), FunctionKind::Sweep)
        } else if sel == self.rescue_funds {
            ("rescueFunds".into(), FunctionKind::Sweep)
        } else if sel == self.quote {
            ("quote".into(), FunctionKind::View)
        } else if sel == self.get_amounts_out {
            ("getAmountsOut".into(), FunctionKind::View)
        } else if sel == self.get_amounts_in {
            ("getAmountsIn".into(), FunctionKind::View)
        } else {
            (format!("unknown_0x{}", hex4(sel)), FunctionKind::Other)
        }
    }
}

// ---------------------------------------------------------------------------
// Bytecode assembler and reusable fixture snippets
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum AsmItem {
    Byte(u8),
    Raw(Vec<u8>),
    Label(String),
    Ref(String),
}

#[derive(Default)]
struct Asm {
    items: Vec<AsmItem>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) -> &mut Self {
        self.items.push(AsmItem::Byte(byte));
        self
    }

    fn push_slice(&mut self, bytes: &[u8]) -> &mut Self {
        if bytes.is_empty() {
            return self.push_u64(0);
        }
        let take = bytes.len().min(32);
        let opcode = 0x60 + (take as u8 - 1);
        self.items.push(AsmItem::Byte(opcode));
        self.items.push(AsmItem::Raw(bytes[..take].to_vec()));
        self
    }

    fn push_u64(&mut self, value: u64) -> &mut Self {
        let be = value.to_be_bytes();
        if let Some(pos) = be.iter().position(|&b| b != 0) {
            self.push_slice(&be[pos..])
        } else {
            self.push_slice(&[0])
        }
    }

    fn push_selector(&mut self, sel: [u8; 4]) -> &mut Self {
        self.push_slice(&sel)
    }

    fn push_word(&mut self, word: &[u8; 32]) -> &mut Self {
        if let Some(pos) = word.iter().position(|&b| b != 0) {
            self.push_slice(&word[pos..])
        } else {
            self.push_slice(&[0])
        }
    }

    /// Emit an exact PUSHn immediate (preserving explicit leading zero bytes).
    fn push_raw(&mut self, bytes: &[u8]) -> &mut Self {
        assert!(
            !bytes.is_empty() && bytes.len() <= 32,
            "PUSH immediate fits"
        );
        self.op(0x60 + (bytes.len() as u8 - 1));
        self.items.push(AsmItem::Raw(bytes.to_vec()));
        self
    }

    fn label(&mut self, name: &str) -> &mut Self {
        self.items.push(AsmItem::Label(name.to_string()));
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.items.push(AsmItem::Ref(name.to_string()));
        self
    }

    fn jump(&mut self, label: &str) -> &mut Self {
        self.push_label(label).op(0x56)
    }

    fn jumpi(&mut self, label: &str) -> &mut Self {
        self.push_label(label).op(0x57)
    }

    fn finish(self) -> Vec<u8> {
        let mut labels = BTreeMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                AsmItem::Byte(_) => pc += 1,
                AsmItem::Raw(bytes) => pc += bytes.len(),
                AsmItem::Label(name) => {
                    labels.insert(name.clone(), pc);
                }
                AsmItem::Ref(_) => pc += 3,
            }
        }
        let mut out = Vec::with_capacity(pc);
        for item in self.items {
            match item {
                AsmItem::Byte(b) => out.push(b),
                AsmItem::Raw(bytes) => out.extend_from_slice(&bytes),
                AsmItem::Label(_) => {}
                AsmItem::Ref(name) => {
                    let target = *labels.get(&name).expect("label must exist");
                    assert!(target <= u16::MAX as usize, "test label offset fits u16");
                    out.push(0x61);
                    out.extend_from_slice(&(target as u16).to_be_bytes());
                }
            }
        }
        out
    }
}

fn emit_dispatch(asm: &mut Asm, functions: &[([u8; 4], &str)]) {
    // selector = calldataload(0) >> 224
    asm.push_u64(0).op(0x35).push_u64(0xe0).op(0x1c);
    for (sel, label) in functions {
        asm.op(0x80).push_selector(*sel).op(0x14).jumpi(label);
    }
    asm.op(0x50).push_u64(0).push_u64(0).op(0xfd);
}

fn emit_body(asm: &mut Asm, label: &str) {
    asm.label(label).op(0x5b).op(0x50);
}

fn emit_revert_sink(asm: &mut Asm, label: &str) {
    asm.label(label).op(0x5b).push_u64(0).push_u64(0).op(0xfd);
}

fn emit_allowlist_guard(asm: &mut Asm, target_off: u64, base_slot: u64, revert: &str) {
    // allowedTargets[target] != 0
    asm.push_u64(target_off).op(0x35); // target
    asm.push_u64(0).op(0x52); // mstore(0, target)
    asm.push_u64(base_slot).push_u64(0x20).op(0x52); // mstore(0x20, base_slot)
    asm.push_u64(0x40).push_u64(0).op(0x20); // keccak256(0, 0x40)
    asm.op(0x54); // sload
    asm.op(0x15).jumpi(revert); // revert when allowlist value is zero
}

fn emit_selector_blocklist(asm: &mut Asm, sels: &SelectorSet, revert: &str) {
    asm.push_u64(0).op(0x35).push_u64(0xe0).op(0x1c);
    for bad in [sels.transfer_from, sels.approve, sels.permit] {
        asm.op(0x80).push_selector(bad).op(0x14).jumpi(revert);
    }
    asm.op(0x50);
}

fn emit_deadline_guard(asm: &mut Asm, deadline_off: u64, revert: &str) {
    // failure = TIMESTAMP > deadline; passed path establishes deadline >= TIMESTAMP
    asm.push_u64(deadline_off)
        .op(0x35)
        .op(0x42)
        .op(0x11)
        .jumpi(revert);
}

fn emit_inverted_deadline_guard(asm: &mut Asm, deadline_off: u64, revert: &str) {
    // wrong polarity: rejects TIMESTAMP < deadline, passing path enforces TIMESTAMP >= deadline
    asm.push_u64(deadline_off)
        .op(0x35)
        .op(0x42)
        .op(0x10)
        .jumpi(revert);
}

fn emit_only_owner(asm: &mut Asm, owner_slot: u64, revert: &str) {
    asm.push_u64(owner_slot).op(0x54); // owner
    asm.op(0x33).op(0x14); // caller == owner
    asm.op(0x15).jumpi(revert); // revert if not equal
}

fn emit_inverted_owner(asm: &mut Asm, owner_slot: u64, revert: &str) {
    // wrong polarity: revert when caller == owner, allow non-owners through
    asm.push_u64(owner_slot).op(0x54);
    asm.op(0x33).op(0x14).jumpi(revert);
}

fn emit_origin_owner(asm: &mut Asm, owner_slot: u64, revert: &str) {
    asm.push_u64(owner_slot).op(0x54);
    asm.op(0x32).op(0x14); // origin == owner (phishing-prone)
    asm.op(0x15).jumpi(revert);
}

fn emit_in_swap_lock_guard(asm: &mut Asm, transient_slot: u64, revert: &str) {
    // require TLOAD(slot) != 0; failure jumps if ISZERO(lock) is true
    asm.push_u64(transient_slot).op(0x5c).op(0x15).jumpi(revert);
}

fn emit_transient_reentrancy_lock(asm: &mut Asm, slot: u64, revert: &str) {
    // require TLOAD(slot) == 0 (unlocked)
    asm.push_u64(slot).op(0x5c).jumpi(revert);
    // acquire: TSTORE(slot, 1)
    asm.push_u64(1).push_u64(slot).op(0x5d);
}

fn emit_storage_reentrancy_lock(
    asm: &mut Asm,
    slot: u64,
    unlocked: u64,
    entered: u64,
    revert: &str,
) {
    // require SLOAD(slot) == unlocked
    asm.push_u64(slot).op(0x54);
    asm.push_u64(unlocked).op(0x14).op(0x15).jumpi(revert);
    // acquire: SSTORE(slot, entered)
    asm.push_u64(entered).push_u64(slot).op(0x55);
}

fn emit_arbitrary_call(asm: &mut Asm, target_off: u64) {
    // calldatacopy(mem[0..], calldata[0..calldatasize])
    asm.op(0x36).push_u64(0).push_u64(0).op(0x37);
    // CALL(gas, calldata[target_off], 0, 0, CALLDATASIZE, 0, 0)
    asm.push_u64(0) // outSize
        .push_u64(0) // outOff
        .op(0x36) // inSize
        .push_u64(0) // inOff
        .push_u64(0) // value
        .push_u64(target_off)
        .op(0x35) // target
        .op(0x5a) // gas
        .op(0xf1);
}

fn emit_hardcoded_target_call(asm: &mut Asm, target_word: &[u8; 32]) {
    asm.op(0x36).push_u64(0).push_u64(0).op(0x37);
    asm.push_u64(0)
        .push_u64(0)
        .op(0x36)
        .push_u64(0)
        .push_u64(0)
        .push_word(target_word)
        .op(0x5a)
        .op(0xf1);
}

fn emit_checked_call_result(asm: &mut Asm, revert: &str) {
    // success is on top; ISZERO(success) true means failure -> revert
    asm.op(0x15).jumpi(revert);
}

fn emit_swap_minout_check(asm: &mut Asm, minout_off: u64, revert: &str, inverted: bool) {
    // copy 32 bytes of returndata to mem[0] and load as received amount
    asm.push_u64(32).push_u64(0).push_u64(0).op(0x3e);
    asm.push_u64(0).op(0x51); // received
    asm.push_u64(minout_off).op(0x35); // minOut
    asm.op(0x90); // SWAP1 -> [minOut, received]
    if inverted {
        asm.op(0x11); // GT(received, minOut) -> passing received <= minOut (wrong polarity)
    } else {
        asm.op(0x10); // LT(received, minOut) -> passing received >= minOut
    }
    asm.jumpi(revert);
}

fn emit_balance_of_this_call(asm: &mut Asm, sels: &SelectorSet) {
    // mem[0..4] = balanceOf selector; mem[4..36] = address(this)
    asm.push_selector(sels.balance_of)
        .push_u64(0xe0)
        .op(0x1b) // SHL
        .push_u64(0)
        .op(0x52); // mstore(0, selector << 224)
    asm.op(0x30).push_u64(4).op(0x52); // mstore(4, address(this))
    // STATICCALL(gas, token=calldata[4], inOff=0, inSize=36, outOff=0, outSize=0)
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(36)
        .push_u64(0)
        .push_u64(4)
        .op(0x35)
        .op(0x5a)
        .op(0xfa);
}

fn emit_token_transfer_call(
    asm: &mut Asm,
    sels: &SelectorSet,
    token_off: u64,
    recipient_off: u64,
    amount_already_on_stack: bool,
    revert: &str,
) {
    // mem[0..4] = transfer selector
    asm.push_selector(sels.transfer)
        .push_u64(0xe0)
        .op(0x1b)
        .push_u64(0)
        .op(0x52);
    // mem[4..36] = recipient
    asm.push_u64(recipient_off).op(0x35).push_u64(4).op(0x52);
    // mem[36..68] = amount (on stack if requested, else BALANCE/SELFBALANCE not here)
    if amount_already_on_stack {
        asm.push_u64(36).op(0x52);
    }
    // CALL(gas, token, 0, 0, 68, 0, 0)
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(68)
        .push_u64(0)
        .push_u64(0)
        .push_u64(token_off)
        .op(0x35)
        .op(0x5a)
        .op(0xf1);
    emit_checked_call_result(asm, revert);
}

fn emit_checked_refund_eth(asm: &mut Asm, revert: &str) {
    // CALL(gas, CALLER, SELFBALANCE, 0, 0, 0, 0)
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(0)
        .push_u64(0)
        .op(0x47) // SELFBALANCE value
        .op(0x33) // CALLER target
        .op(0x5a)
        .op(0xf1);
    emit_checked_call_result(asm, revert);
}

fn emit_call_success_ne_zero_guard(asm: &mut Asm, revert: &str) {
    // require(success != 0): EQ(success, 0) -> jumpi revert on failure.
    asm.push_u64(0).op(0x14).jumpi(revert);
}

fn emit_inverted_allowlist_guard(asm: &mut Asm, target_off: u64, base_slot: u64, revert: &str) {
    // Inverted polarity: revert when allowed[target] != 0, pass when zero.
    asm.push_u64(target_off).op(0x35);
    asm.push_u64(0).op(0x52);
    asm.push_u64(base_slot).push_u64(0x20).op(0x52);
    asm.push_u64(0x40).push_u64(0).op(0x20);
    asm.op(0x54); // sload allowed[target]
    asm.jumpi(revert);
}

fn emit_vyper_allowlist_guard(asm: &mut Asm, target_off: u64, base_slot: u64, revert: &str) {
    // Vyper mapping order: keccak256(slot . key), slot at mem[0], key at mem[0x20].
    asm.push_u64(base_slot).push_u64(0).op(0x52);
    asm.push_u64(target_off).op(0x35).push_u64(0x20).op(0x52);
    asm.push_u64(0x40).push_u64(0).op(0x20);
    asm.op(0x54).op(0x15).jumpi(revert);
}

fn emit_vyper_role_guard(asm: &mut Asm, base_slot: u64, revert: &str) {
    // Vyper role mapping: roles[msg.sender] != 0.
    asm.push_u64(base_slot).push_u64(0).op(0x52);
    asm.op(0x33).push_u64(0x20).op(0x52);
    asm.push_u64(0x40).push_u64(0).op(0x20);
    asm.op(0x54).op(0x15).jumpi(revert);
}

fn emit_constant_target_allowlist(asm: &mut Asm, target_off: u64, imm: &[u8], revert: &str) {
    // require(calldata[target] == hardcoded address constant).
    asm.push_u64(target_off).op(0x35);
    asm.push_raw(imm);
    asm.op(0x14).op(0x15).jumpi(revert);
}

fn emit_deadline_success_iszero_gt(asm: &mut Asm, deadline_off: u64, ok: &str) {
    // cond = ISZERO(GT(TIMESTAMP, deadline)); jump to ok when valid.
    asm.push_u64(deadline_off)
        .op(0x35)
        .op(0x42)
        .op(0x11)
        .op(0x15)
        .jumpi(ok);
    asm.push_u64(0).push_u64(0).op(0xfd);
    asm.label(ok).op(0x5b);
}

fn emit_deadline_success_iszero_lt(asm: &mut Asm, deadline_off: u64, ok: &str) {
    // cond = ISZERO(LT(deadline, TIMESTAMP)); jump to ok when valid.
    asm.op(0x42)
        .push_u64(deadline_off)
        .op(0x35)
        .op(0x10)
        .op(0x15)
        .jumpi(ok);
    asm.push_u64(0).push_u64(0).op(0xfd);
    asm.label(ok).op(0x5b);
}

fn emit_minout_success_iszero_lt(asm: &mut Asm, minout_off: u64, ok: &str) {
    // cond = ISZERO(LT(received, minOut)); jump to ok when valid.
    asm.push_u64(32).push_u64(0).push_u64(0).op(0x3e);
    asm.push_u64(minout_off).op(0x35);
    asm.push_u64(0).op(0x51);
    asm.op(0x10).op(0x15).jumpi(ok);
    asm.push_u64(0).push_u64(0).op(0xfd);
    asm.label(ok).op(0x5b);
}

fn emit_minout_success_gt_sub_one(asm: &mut Asm, minout_off: u64, ok: &str) {
    // cond = GT(received, SUB(minOut, 1)); jump to ok when valid.
    asm.push_u64(32).push_u64(0).push_u64(0).op(0x3e);
    asm.push_u64(1);
    asm.push_u64(minout_off).op(0x35);
    asm.op(0x03);
    asm.push_u64(0).op(0x51);
    asm.op(0x11).jumpi(ok);
    asm.push_u64(0).push_u64(0).op(0xfd);
    asm.label(ok).op(0x5b);
}

fn emit_self_pull_or_tainted_transfer_from(
    asm: &mut Asm,
    sels: &SelectorSet,
    token_off: u64,
    from_is_caller: bool,
    from_off: u64,
    recipient_off: u64,
    amount_off: u64,
) {
    // mem[0..4] = transferFrom selector; mem[4..36] = from; mem[36..68] = to;
    // mem[68..100] = amount.
    asm.push_selector(sels.transfer_from)
        .push_u64(0xe0)
        .op(0x1b)
        .push_u64(0)
        .op(0x52);
    if from_is_caller {
        asm.op(0x33);
    } else {
        asm.push_u64(from_off).op(0x35);
    }
    asm.push_u64(4).op(0x52);
    asm.push_u64(recipient_off).op(0x35).push_u64(36).op(0x52);
    asm.push_u64(amount_off).op(0x35).push_u64(68).op(0x52);
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(100)
        .push_u64(0)
        .push_u64(0)
        .push_u64(token_off)
        .op(0x35)
        .op(0x5a)
        .op(0xf1);
}

fn emit_sweep_transfer_to_treasury(
    asm: &mut Asm,
    sels: &SelectorSet,
    token_off: u64,
    treasury_imm: &[u8],
    revert: &str,
) {
    emit_balance_of_this_call(asm, sels);
    asm.push_selector(sels.transfer)
        .push_u64(0xe0)
        .op(0x1b)
        .push_u64(0)
        .op(0x52);
    asm.push_raw(treasury_imm).push_u64(4).op(0x52);
    asm.push_u64(36).op(0x52);
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(68)
        .push_u64(0)
        .push_u64(0)
        .push_u64(token_off)
        .op(0x35)
        .op(0x5a)
        .op(0xf1);
    emit_checked_call_result(asm, revert);
}

fn emit_staticcall_caller_target(asm: &mut Asm, target_off: u64) {
    // STATICCALL(gas, calldata[target], 0, CALLDATASIZE, 0, 0)
    asm.op(0x36).push_u64(0).push_u64(0).op(0x37);
    asm.push_u64(0)
        .push_u64(0)
        .op(0x36)
        .push_u64(0)
        .push_u64(target_off)
        .op(0x35)
        .op(0x5a)
        .op(0xfa);
    asm.op(0x50);
}

fn emit_in_swap_storage_lock_guard(asm: &mut Asm, slot: u64, revert: &str) {
    // require SLOAD(slot) != 0 (active swap execution flag)
    asm.push_u64(slot).op(0x54).op(0x15).jumpi(revert);
}

// ---------------------------------------------------------------------------
// Symbolic values, predicates, and memory taint model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Sym {
    Const([u8; 32]),
    Calldata {
        offset: Option<u64>,
    },
    SelectorValue(Box<Sym>),
    Caller,
    Origin,
    Address,
    Timestamp,
    CallValue,
    SelfBalance,
    BalanceRead,
    SwapOutput,
    CallResult(u64),
    StorageLoad {
        slot: Box<Sym>,
        key: Option<Box<Sym>>,
    },
    TransientLoad(Box<Sym>),
    MappingSlot {
        base: Box<Sym>,
        key: Box<Sym>,
    },
    Bin {
        op: &'static str,
        a: Box<Sym>,
        b: Box<Sym>,
    },
    Unary {
        op: &'static str,
        a: Box<Sym>,
    },
    Unknown,
}

fn const_from_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

fn const_is_zero(w: &[u8; 32]) -> bool {
    w.iter().all(|&b| b == 0)
}

fn const_to_u64(w: &[u8; 32]) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&w[24..]);
    Some(u64::from_be_bytes(tail))
}

fn const_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a == b
}

fn const_shl(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let s = shift as usize;
    let mut out = [0u8; 32];
    for bit in s..256usize {
        let src = bit - s;
        let src_byte = 31 - src / 8;
        let src_bit = 7 - src % 8;
        let bit_val = (value[src_byte] >> src_bit) & 1;
        if bit_val != 0 {
            let dst_byte = 31 - bit / 8;
            let dst_bit = 7 - bit % 8;
            out[dst_byte] |= 1 << dst_bit;
        }
    }
    out
}

fn const_shr(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let s = shift as usize;
    let mut out = [0u8; 32];
    for bit in 0..256usize {
        let src = bit + s;
        if src >= 256 {
            break;
        }
        let src_byte = 31 - src / 8;
        let src_bit = 7 - src % 8;
        let bit_val = (value[src_byte] >> src_bit) & 1;
        if bit_val != 0 {
            let dst_byte = 31 - bit / 8;
            let dst_bit = 7 - bit % 8;
            out[dst_byte] |= 1 << dst_bit;
        }
    }
    out
}

fn const_bitop(op: u8, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = match op {
            0x16 => a[i] & b[i],
            0x17 => a[i] | b[i],
            0x18 => a[i] ^ b[i],
            _ => 0,
        };
    }
    out
}

const MAX_SYM_NODES: usize = 96;

/// Iteratively measure whether a symbolic expression fits within a node budget.
/// Bounding expression size prevents `DUP; <binop>` chains from building
/// exponential trees that could exhaust memory or the native stack.
fn sym_size_within(s: &Sym, limit: usize) -> bool {
    let mut stack = vec![s];
    let mut count = 0usize;
    while let Some(node) = stack.pop() {
        count += 1;
        if count > limit {
            return false;
        }
        match node {
            Sym::SelectorValue(a) | Sym::TransientLoad(a) | Sym::Unary { a, .. } => stack.push(a),
            Sym::StorageLoad { slot, key } => {
                stack.push(slot);
                if let Some(k) = key {
                    stack.push(k);
                }
            }
            Sym::MappingSlot { base, key } => {
                stack.push(base);
                stack.push(key);
            }
            Sym::Bin { a, b, .. } => {
                stack.push(a);
                stack.push(b);
            }
            _ => {}
        }
    }
    true
}

fn bound_sym(s: Sym) -> Sym {
    if sym_size_within(&s, MAX_SYM_NODES) {
        s
    } else {
        Sym::Unknown
    }
}

fn sym_bin(op: &'static str, a: Sym, b: Sym) -> Sym {
    // Constant folding for the operations relevant to selectors and guards.
    if let (Sym::Const(x), Sym::Const(y)) = (&a, &b) {
        match op {
            "EQ" => return Sym::Const(const_from_u64(u64::from(const_eq(x, y)))),
            "ISZERO" => return Sym::Const(const_from_u64(u64::from(const_is_zero(x)))),
            "AND" | "OR" | "XOR" => {
                let byte_op = match op {
                    "AND" => 0x16,
                    "OR" => 0x17,
                    _ => 0x18,
                };
                return Sym::Const(const_bitop(byte_op, x, y));
            }
            "SHL" => {
                if let Some(s) = const_to_u64(x) {
                    return Sym::Const(const_shl(y, s));
                }
            }
            "SHR" => {
                if let Some(s) = const_to_u64(x) {
                    return Sym::Const(const_shr(y, s));
                }
            }
            "ADD" => {
                if let (Some(xv), Some(yv)) = (const_to_u64(x), const_to_u64(y)) {
                    return Sym::Const(const_from_u64(xv.wrapping_add(yv)));
                }
            }
            "SUB" => {
                if let (Some(xv), Some(yv)) = (const_to_u64(x), const_to_u64(y)) {
                    return Sym::Const(const_from_u64(xv.wrapping_sub(yv)));
                }
            }
            "LT" => {
                if let (Some(xv), Some(yv)) = (const_to_u64(x), const_to_u64(y)) {
                    return Sym::Const(const_from_u64(u64::from(xv < yv)));
                }
            }
            "GT" => {
                if let (Some(xv), Some(yv)) = (const_to_u64(x), const_to_u64(y)) {
                    return Sym::Const(const_from_u64(u64::from(xv > yv)));
                }
            }
            _ => {}
        }
    }
    bound_sym(Sym::Bin {
        op,
        a: Box::new(a),
        b: Box::new(b),
    })
}

fn sym_unary(op: &'static str, a: Sym) -> Sym {
    if op == "ISZERO"
        && let Sym::Const(x) = &a
    {
        return Sym::Const(const_from_u64(u64::from(const_is_zero(x))));
    }
    bound_sym(Sym::Unary { op, a: Box::new(a) })
}

impl Sym {
    fn contains_calldata(&self) -> bool {
        match self {
            Sym::Calldata { .. } => true,
            Sym::SelectorValue(inner) => inner.contains_calldata(),
            Sym::Bin { a, b, .. } => a.contains_calldata() || b.contains_calldata(),
            Sym::Unary { a, .. } => a.contains_calldata(),
            _ => false,
        }
    }

    fn contains_selector_value(&self) -> bool {
        match self {
            Sym::SelectorValue(_) => true,
            Sym::Bin { a, b, .. } => a.contains_selector_value() || b.contains_selector_value(),
            Sym::Unary { a, .. } => a.contains_selector_value(),
            _ => false,
        }
    }

    fn contains_timestamp(&self) -> bool {
        match self {
            Sym::Timestamp => true,
            Sym::Bin { a, b, .. } => a.contains_timestamp() || b.contains_timestamp(),
            Sym::Unary { a, .. } => a.contains_timestamp(),
            _ => false,
        }
    }

    fn contains_output(&self) -> bool {
        match self {
            Sym::SwapOutput | Sym::BalanceRead | Sym::SelfBalance => true,
            Sym::Bin { a, b, .. } => a.contains_output() || b.contains_output(),
            Sym::Unary { a, .. } => a.contains_output(),
            _ => false,
        }
    }

    fn contains_caller(&self) -> bool {
        match self {
            Sym::Caller => true,
            Sym::Bin { a, b, .. } => a.contains_caller() || b.contains_caller(),
            Sym::Unary { a, .. } => a.contains_caller(),
            _ => false,
        }
    }

    fn contains_origin(&self) -> bool {
        match self {
            Sym::Origin => true,
            Sym::Bin { a, b, .. } => a.contains_origin() || b.contains_origin(),
            Sym::Unary { a, .. } => a.contains_origin(),
            _ => false,
        }
    }

    fn contains_balance(&self) -> bool {
        match self {
            Sym::SelfBalance | Sym::BalanceRead => true,
            Sym::Bin { a, b, .. } => a.contains_balance() || b.contains_balance(),
            Sym::Unary { a, .. } => a.contains_balance(),
            _ => false,
        }
    }

    fn calldata_offsets(&self) -> BTreeSet<Option<u64>> {
        let mut out = BTreeSet::new();
        self.collect_calldata_offsets(&mut out);
        out
    }

    fn collect_calldata_offsets(&self, out: &mut BTreeSet<Option<u64>>) {
        match self {
            Sym::Calldata { offset } => {
                out.insert(*offset);
            }
            Sym::SelectorValue(inner) => inner.collect_calldata_offsets(out),
            Sym::Bin { a, b, .. } => {
                a.collect_calldata_offsets(out);
                b.collect_calldata_offsets(out);
            }
            Sym::Unary { a, .. } => a.collect_calldata_offsets(out),
            _ => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MemTaint {
    CalldataArg,
    CalldataPayload,
    Balance,
    SwapOutput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MemRange {
    start: u64,
    end: u64,
    kind: MemTaint,
}

#[derive(Clone, Debug, Default)]
struct MemState {
    words: BTreeMap<u64, Sym>,
    /// Concrete bytes written by MSTORE/MSTORE8 (used for selector bytes that
    /// may be partially overwritten by adjacent ABI argument stores).
    bytes: BTreeMap<u64, u8>,
    ranges: Vec<MemRange>,
    any_calldata_payload: bool,
    any_swap_output: bool,
}

impl MemState {
    fn add_range(&mut self, start: u64, end: u64, kind: MemTaint) {
        if end <= start {
            return;
        }
        if kind == MemTaint::CalldataPayload {
            self.any_calldata_payload = true;
        }
        self.ranges.push(MemRange { start, end, kind });
        if self.ranges.len() > 128 {
            self.ranges.remove(0);
        }
    }

    fn clear_words_overlapping(&mut self, start: u64, end: u64) {
        if end <= start {
            return;
        }
        self.words
            .retain(|&o, _| !(o < end && start < o.saturating_add(32)));
    }

    fn clear_bytes_in_range(&mut self, start: u64, end: u64) {
        if end <= start {
            return;
        }
        self.bytes.retain(|&o, _| o < start || o >= end);
    }

    fn write_const_bytes(&mut self, start: u64, word: &[u8; 32]) {
        for (i, &byte) in word.iter().enumerate() {
            self.bytes.insert(start.saturating_add(i as u64), byte);
        }
        while self.bytes.len() > 8192 {
            let Some(first) = self.bytes.keys().next().copied() else {
                break;
            };
            self.bytes.remove(&first);
        }
    }

    fn insert_word(&mut self, offset: u64, value: Sym) {
        self.words.insert(offset, value);
        while self.words.len() > 4096 {
            let Some(first) = self.words.keys().next().copied() else {
                break;
            };
            self.words.remove(&first);
        }
    }

    fn invalidate_all(&mut self) {
        self.words.clear();
        self.bytes.clear();
    }

    fn range_has(&self, start: u64, end: u64, kind: &MemTaint) -> bool {
        if matches!(kind, MemTaint::CalldataPayload) && self.any_calldata_payload {
            return true;
        }
        if matches!(kind, MemTaint::SwapOutput) && self.any_swap_output {
            return true;
        }
        self.ranges
            .iter()
            .any(|r| &r.kind == kind && r.start < end && start < r.end)
    }

    fn range_has_balance(&self, start: u64, end: u64) -> bool {
        self.ranges
            .iter()
            .any(|r| r.kind == MemTaint::Balance && r.start < end && start < r.end)
    }

    fn range_has_swap_output(&self, start: u64, end: u64) -> bool {
        self.any_swap_output
            || self
                .ranges
                .iter()
                .any(|r| r.kind == MemTaint::SwapOutput && r.start < end && start < r.end)
    }

    fn selector_at(&self, offset: u64) -> Option<[u8; 4]> {
        let b0 = *self.bytes.get(&offset)?;
        let b1 = *self.bytes.get(&offset.saturating_add(1))?;
        let b2 = *self.bytes.get(&offset.saturating_add(2))?;
        let b3 = *self.bytes.get(&offset.saturating_add(3))?;
        Some([b0, b1, b2, b3])
    }

    fn word_contains_address_in_range(&self, start: u64, end: u64) -> bool {
        self.words
            .iter()
            .any(|(off, sym)| *off >= start && *off < end && matches!(sym, Sym::Address))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LockGuard {
    slot: Sym,
    unlocked: Option<Sym>,
}

#[derive(Clone, Debug, Default)]
struct Facts {
    allowed_targets: Vec<Sym>,
    blocked_selectors: BTreeSet<[u8; 4]>,
    admin_auth: bool,
    in_swap_lock: bool,
    deadline_checked: bool,
    min_out_checked: bool,
    active_locks: Vec<Sym>,
    lock_guard_slots: Vec<LockGuard>,
}

#[derive(Clone, Debug)]
enum Pred {
    NonZero(Sym),
    Zero(Sym),
    Eq(Sym, Sym),
    Ne(Sym, Sym),
    Lt(Sym, Sym),
    Le(Sym, Sym),
    Gt(Sym, Sym),
    Ge(Sym, Sym),
}

fn passed_predicates(cond: &Sym, truth: bool) -> Vec<Pred> {
    match cond {
        Sym::Unary { op: "ISZERO", a } => passed_predicates(a, !truth),
        Sym::Bin { op: "EQ", a, b } => {
            if truth {
                vec![Pred::Eq((**a).clone(), (**b).clone())]
            } else {
                vec![Pred::Ne((**a).clone(), (**b).clone())]
            }
        }
        Sym::Bin { op: "LT", a, b } => {
            if truth {
                vec![Pred::Lt((**a).clone(), (**b).clone())]
            } else {
                vec![Pred::Ge((**a).clone(), (**b).clone())]
            }
        }
        Sym::Bin { op: "GT", a, b } => {
            if truth {
                vec![Pred::Gt((**a).clone(), (**b).clone())]
            } else {
                vec![Pred::Le((**a).clone(), (**b).clone())]
            }
        }
        Sym::Bin { op: "SUB", a, b } => {
            // `ISZERO(SUB(a,b))` is handled above as `Eq(a,b)` only if explicitly built.
            let eq = Sym::Bin {
                op: "EQ",
                a: a.clone(),
                b: b.clone(),
            };
            passed_predicates(&eq, truth)
        }
        _ => {
            if truth {
                vec![Pred::NonZero(cond.clone())]
            } else {
                vec![Pred::Zero(cond.clone())]
            }
        }
    }
}

fn is_minout_pred(pred: &Pred) -> bool {
    let (left, right, valid_order) = match pred {
        Pred::Ge(l, r) | Pred::Gt(l, r) => (l, r, true),
        Pred::Le(l, r) | Pred::Lt(l, r) => (l, r, false),
        _ => return false,
    };
    let is_minout = |s: &Sym| {
        s.calldata_offsets()
            .iter()
            .any(|off| matches!(off, Some(o) if *o >= 4))
    };
    let is_received = |s: &Sym| s.contains_output() && !s.contains_calldata();
    if valid_order {
        is_received(left) && is_minout(right) && !is_received(right)
    } else {
        is_minout(left) && is_received(right) && !is_received(left)
    }
}

fn is_deadline_pred(pred: &Pred) -> bool {
    let (left, right, timestamp_is_lower) = match pred {
        Pred::Lt(l, r) | Pred::Le(l, r) => (l, r, true),
        Pred::Gt(l, r) | Pred::Ge(l, r) => (l, r, false),
        _ => return false,
    };
    let has_deadline = |s: &Sym| {
        s.calldata_offsets()
            .iter()
            .any(|off| matches!(off, Some(o) if *o >= 4))
    };
    if timestamp_is_lower {
        left.contains_timestamp() && !right.contains_timestamp() && has_deadline(right)
    } else {
        right.contains_timestamp() && !left.contains_timestamp() && has_deadline(left)
    }
}

fn pred_allowlist_key(pred: &Pred) -> Option<Sym> {
    match pred {
        Pred::NonZero(Sym::StorageLoad { key: Some(k), .. }) if k.contains_calldata() => {
            Some((**k).clone())
        }
        Pred::Eq(Sym::StorageLoad { key: Some(k), .. }, Sym::Const(w))
        | Pred::Eq(Sym::Const(w), Sym::StorageLoad { key: Some(k), .. })
            if !const_is_zero(w) && k.contains_calldata() =>
        {
            Some((**k).clone())
        }
        Pred::Ne(Sym::StorageLoad { key: Some(k), .. }, Sym::Const(w))
        | Pred::Ne(Sym::Const(w), Sym::StorageLoad { key: Some(k), .. })
            if const_is_zero(w) && k.contains_calldata() =>
        {
            Some((**k).clone())
        }
        // Direct equality against a hardcoded allowed target address/constant.
        // Positive equality only: an inverted `target != allowed` guard must not
        // be credited as an allowlist.
        Pred::Eq(a, Sym::Const(w)) | Pred::Eq(Sym::Const(w), a)
            if !const_is_zero(w)
                && a.contains_calldata()
                && !matches!(a, Sym::StorageLoad { .. } | Sym::SelectorValue(_)) =>
        {
            Some(a.clone())
        }
        _ => None,
    }
}

fn role_key_is_caller(k: &Sym) -> bool {
    k.contains_caller() && !k.contains_origin() && !k.contains_calldata()
}

fn pred_is_admin_auth(pred: &Pred) -> bool {
    match pred {
        Pred::Eq(a, b) => {
            let a_caller = matches!(a, Sym::Caller);
            let b_caller = matches!(b, Sym::Caller);
            if a_caller != b_caller {
                let other = if a_caller { b } else { a };
                if other.contains_origin() || other.contains_calldata() {
                    return false;
                }
                if let Sym::StorageLoad { key: Some(k), .. } = other {
                    if k.contains_origin() || k.contains_calldata() {
                        return false;
                    }
                    return true;
                }
                if matches!(other, Sym::StorageLoad { .. } | Sym::Const(_)) {
                    return true;
                }
            }
            // Role mapping equality: roles[msg.sender] == 1 / != 0.
            match (a, b) {
                (Sym::StorageLoad { key: Some(k), .. }, Sym::Const(w))
                | (Sym::Const(w), Sym::StorageLoad { key: Some(k), .. }) => {
                    role_key_is_caller(k) && !const_is_zero(w)
                }
                _ => false,
            }
        }
        Pred::NonZero(Sym::StorageLoad { key: Some(k), .. }) => role_key_is_caller(k),
        Pred::Ne(Sym::StorageLoad { key: Some(k), .. }, Sym::Const(w))
        | Pred::Ne(Sym::Const(w), Sym::StorageLoad { key: Some(k), .. }) => {
            const_is_zero(w) && role_key_is_caller(k)
        }
        _ => false,
    }
}

fn pred_is_swap_context_lock(pred: &Pred) -> bool {
    matches!(
        pred,
        Pred::NonZero(Sym::TransientLoad(_)) | Pred::NonZero(Sym::StorageLoad { key: None, .. })
    )
}

fn pred_selector_blocked(pred: &Pred, sels: &SelectorSet) -> Option<[u8; 4]> {
    let dangerous = sels.dangerous_selectors();
    match pred {
        Pred::Ne(a, Sym::Const(w)) | Pred::Ne(Sym::Const(w), a) if a.contains_selector_value() => {
            let high = [w[0], w[1], w[2], w[3]];
            let low = [w[28], w[29], w[30], w[31]];
            if dangerous.contains(&low) {
                Some(low)
            } else if dangerous.contains(&high) {
                Some(high)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Recognize only positive "unlocked" guards for a reentrancy lock slot.
/// Inverted (`!= unlocked`), comparison-only, or cross-slot guards do not count.
fn extract_lock_guard(pred: &Pred) -> Option<LockGuard> {
    let zero = Sym::Const([0u8; 32]);
    match pred {
        Pred::Zero(Sym::StorageLoad { slot, key: None }) => Some(LockGuard {
            slot: (**slot).clone(),
            unlocked: Some(zero),
        }),
        Pred::Zero(Sym::TransientLoad(slot)) => Some(LockGuard {
            slot: (**slot).clone(),
            unlocked: Some(zero),
        }),
        Pred::Eq(a, b) => {
            let pair = |s: &Sym, c: &Sym| -> Option<LockGuard> {
                let (slot, value) = match (s, c) {
                    (Sym::StorageLoad { slot, key: None }, Sym::Const(w))
                    | (Sym::Const(w), Sym::StorageLoad { slot, key: None }) => {
                        ((**slot).clone(), *w)
                    }
                    (Sym::TransientLoad(slot), Sym::Const(w))
                    | (Sym::Const(w), Sym::TransientLoad(slot)) => ((**slot).clone(), *w),
                    _ => return None,
                };
                Some(LockGuard {
                    slot,
                    unlocked: Some(Sym::Const(value)),
                })
            };
            pair(a, b).or_else(|| pair(b, a))
        }
        _ => None,
    }
}

fn lock_slots_equal(a: &Sym, b: &Sym) -> bool {
    a == b
}

fn update_lock_state(facts: &mut Facts, slot: &Sym, value: &Sym) {
    let Some(guard) = facts
        .lock_guard_slots
        .iter()
        .find(|g| lock_slots_equal(&g.slot, slot))
        .cloned()
    else {
        return;
    };
    let matches_unlocked = match &guard.unlocked {
        Some(unlocked) => unlocked == value,
        None => sym_is_const_zero(value),
    };
    if matches_unlocked {
        facts.active_locks.retain(|s| !lock_slots_equal(s, slot));
        return;
    }
    if sym_is_const_zero(value) {
        facts.active_locks.retain(|s| !lock_slots_equal(s, slot));
        return;
    }
    // A lock write must be a concrete nonzero constant different from the
    // guard's unlocked value; attacker-controlled symbolic writes do not lock.
    let Sym::Const(w) = value else {
        return;
    };
    if const_is_zero(w) {
        facts.active_locks.retain(|s| !lock_slots_equal(s, slot));
        return;
    }
    if !facts.active_locks.iter().any(|s| lock_slots_equal(s, slot)) {
        facts.active_locks.push(slot.clone());
    }
}

fn pred_call_success_id(pred: &Pred) -> Option<u64> {
    match pred {
        Pred::NonZero(Sym::CallResult(id)) => Some(*id),
        Pred::Eq(Sym::CallResult(id), Sym::Const(w))
        | Pred::Eq(Sym::Const(w), Sym::CallResult(id))
            if !const_is_zero(w) =>
        {
            Some(*id)
        }
        Pred::Ne(Sym::CallResult(id), Sym::Const(w))
        | Pred::Ne(Sym::Const(w), Sym::CallResult(id))
            if const_is_zero(w) =>
        {
            Some(*id)
        }
        Pred::Gt(Sym::CallResult(id), Sym::Const(w)) if const_is_zero(w) => Some(*id),
        Pred::Ge(Sym::CallResult(id), Sym::Const(w)) if const_to_u64(w).is_some_and(|v| v <= 1) => {
            Some(*id)
        }
        Pred::Lt(Sym::Const(w), Sym::CallResult(id)) if const_to_u64(w).is_some_and(|v| v <= 1) => {
            Some(*id)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Reachable-CFG symbolic path engine and stage-3 detectors
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FunctionKind {
    Swap,
    Sweep,
    View,
    Other,
}

#[derive(Clone, Debug)]
struct FuncInfo {
    selector: [u8; 4],
    entry_pc: usize,
    name: String,
    kind: FunctionKind,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Finding {
    severity: String,
    detector: String,
    function: String,
    selector: String,
    pc: usize,
    detail: String,
}

#[derive(Clone, Debug)]
struct CallMeta {
    pc: usize,
    report_unchecked: bool,
}

#[derive(Clone, Debug)]
struct PathState {
    stack: Vec<Sym>,
    mem: MemState,
    facts: Facts,
    pending_calls: BTreeSet<u64>,
    saw_external_call: bool,
}

impl PathState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            mem: MemState::default(),
            facts: Facts::default(),
            pending_calls: BTreeSet::new(),
            saw_external_call: false,
        }
    }
}

fn pop_sym(stack: &mut Vec<Sym>) -> Sym {
    stack.pop().unwrap_or(Sym::Unknown)
}

fn truncate_stack(stack: &mut Vec<Sym>) {
    if stack.len() > 256 {
        let drop_n = stack.len() - 256;
        stack.drain(0..drop_n);
    }
}

fn sym_const_u64(s: &Sym) -> Option<u64> {
    match s {
        Sym::Const(w) => const_to_u64(w),
        _ => None,
    }
}

fn sym_is_const_zero(s: &Sym) -> bool {
    matches!(s, Sym::Const(w) if const_is_zero(w))
}

fn is_revert_sink(cfg: &ControlFlowGraph, insns: &[Instruction], pc: usize) -> bool {
    let Some(blk) = cfg.blocks.get(&pc) else {
        return false;
    };
    if !blk.ends_with_revert {
        return false;
    }
    insns[blk.insn_start..blk.insn_end].iter().all(|insn| {
        matches!(
            insn.opcode.byte,
            0x5b | 0x5f..=0x7f | 0x50 | 0x80..=0x8f | 0x90..=0x9f | 0xfd | 0xfe
        )
    })
}

fn find_nearby_selector_push(insns: &[Instruction], cmp_idx: usize) -> Option<[u8; 4]> {
    let mut idx = cmp_idx;
    let lower = cmp_idx.saturating_sub(8);
    while idx > lower {
        idx -= 1;
        let insn = &insns[idx];
        if (0x60..=0x63).contains(&insn.opcode.byte) {
            return insn.imm_as_selector4();
        }
        if insn.opcode.byte == 0x5f {
            return Some([0, 0, 0, 0]);
        }
    }
    None
}

fn discover_functions(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    sels: &SelectorSet,
) -> Vec<FuncInfo> {
    let mut found: BTreeMap<[u8; 4], usize> = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if cfg.blocks.contains_key(&0) {
        queue.push_back(0usize);
    }

    while let Some(pc) = queue.pop_front() {
        if !visited.insert(pc) || visited.len() > 4096 {
            continue;
        }
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let b_insns = &insns[blk.insn_start..blk.insn_end];
        let Some(last) = b_insns.last() else {
            continue;
        };
        if last.opcode.byte == 0x57 && b_insns.len() >= 4 {
            let n = b_insns.len();
            let mut classified = None;
            if b_insns[n - 2].opcode.is_push() {
                let true_pc = blk
                    .edges
                    .iter()
                    .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                    .map(|e| e.target_pc);
                let false_pc = blk
                    .edges
                    .iter()
                    .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                    .map(|e| e.target_pc);
                let mut cmp_idx = n - 3;
                let mut inverted = false;
                if b_insns[cmp_idx].opcode.byte == 0x15 && cmp_idx > 0 {
                    inverted = true;
                    cmp_idx -= 1;
                }
                let cmp = b_insns[cmp_idx].opcode.byte;
                if matches!(cmp, 0x14 | 0x18 | 0x03)
                    && let Some(sel) = find_nearby_selector_push(b_insns, cmp_idx)
                {
                    let choose_body = match (cmp, inverted) {
                        (0x14, false) => true_pc.map(|b| (b, false_pc)),
                        (0x14, true) => false_pc.map(|b| (b, true_pc)),
                        (0x18 | 0x03, false) => false_pc.map(|b| (b, true_pc)),
                        (0x18 | 0x03, true) => true_pc.map(|b| (b, false_pc)),
                        _ => None,
                    };
                    if let Some((body_pc, next_pc)) = choose_body {
                        classified = Some((sel, body_pc, next_pc));
                    }
                }
            }
            if let Some((sel, body_pc, next_pc)) = classified {
                if !is_revert_sink(cfg, insns, body_pc) {
                    found.entry(sel).or_insert(body_pc);
                }
                if let Some(next) = next_pc {
                    queue.push_back(next);
                }
                continue;
            }
        }
        // Non-selector prologue/guard blocks: follow non-reverting fallthrough/static edges.
        for edge in &blk.edges {
            if !is_revert_sink(cfg, insns, edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
    }

    found
        .into_iter()
        .map(|(sel, entry_pc)| {
            let (name, kind) = sels.classify(sel);
            FuncInfo {
                selector: sel,
                entry_pc,
                name,
                kind,
            }
        })
        .collect()
}

fn apply_predicates(state: &mut PathState, preds: &[Pred], sels: &SelectorSet) {
    for pred in preds {
        if is_deadline_pred(pred) {
            state.facts.deadline_checked = true;
        }
        if is_minout_pred(pred) {
            state.facts.min_out_checked = true;
        }
        if let Some(key) = pred_allowlist_key(pred) {
            state.facts.allowed_targets.push(key);
        }
        if let Some(blocked) = pred_selector_blocked(pred, sels) {
            state.facts.blocked_selectors.insert(blocked);
        }
        if pred_is_admin_auth(pred) {
            state.facts.admin_auth = true;
        }
        if pred_is_swap_context_lock(pred) {
            state.facts.in_swap_lock = true;
        }
        if let Some(guard) = extract_lock_guard(pred)
            && !state.facts.lock_guard_slots.contains(&guard)
        {
            state.facts.lock_guard_slots.push(guard);
        }
        if let Some(id) = pred_call_success_id(pred) {
            state.pending_calls.remove(&id);
        }
    }
}

fn payload_is_self_pull_transfer_from(
    state: &PathState,
    in_off: Option<u64>,
    in_size: Option<u64>,
    sels: &SelectorSet,
) -> bool {
    let Some(off) = in_off else {
        return false;
    };
    if in_size.is_some_and(|size| size < 36) {
        return false;
    }
    if state.mem.selector_at(off) != Some(sels.transfer_from) {
        return false;
    }
    matches!(
        state.mem.words.get(&off.saturating_add(4)),
        Some(from)
            if from.contains_caller()
                && !from.contains_origin()
                && !from.contains_calldata()
    )
}

fn token_transfer_to_fixed_recipient(
    state: &PathState,
    in_off: Option<u64>,
    in_size: Option<u64>,
    sels: &SelectorSet,
) -> bool {
    let Some(off) = in_off else {
        return false;
    };
    if in_size.is_some_and(|size| size < 36) {
        return false;
    }
    if state.mem.selector_at(off) != Some(sels.transfer) {
        return false;
    }
    matches!(
        state.mem.words.get(&off.saturating_add(4)),
        Some(Sym::Const(w)) if !const_is_zero(w)
    )
}

#[allow(clippy::too_many_arguments)]
fn call_event_findings(
    func: &FuncInfo,
    pc: usize,
    target: &Sym,
    value: &Sym,
    in_off: &Sym,
    in_size: &Sym,
    state: &PathState,
    sels: &SelectorSet,
    findings: &mut BTreeSet<Finding>,
    swap_missing: &mut BTreeSet<String>,
) {
    let in_off_u64 = sym_const_u64(in_off);
    let in_size_u64 = sym_const_u64(in_size);
    let (payload_tainted, balance_transfer) =
        if let (Some(off), Some(size)) = (in_off_u64, in_size_u64) {
            let range_end = off.saturating_add(size);
            (
                state
                    .mem
                    .range_has(off, range_end, &MemTaint::CalldataPayload)
                    || state.mem.range_has(off, range_end, &MemTaint::CalldataArg),
                state.mem.range_has_balance(off, range_end)
                    || state.mem.range_has_swap_output(off, range_end),
            )
        } else {
            // Symbolic input sizes (e.g. CALLDATASIZE) conservatively inherit the
            // corresponding memory taint.
            (
                state.mem.any_calldata_payload
                    || state
                        .mem
                        .ranges
                        .iter()
                        .any(|r| r.kind == MemTaint::CalldataArg),
                state
                    .mem
                    .ranges
                    .iter()
                    .any(|r| matches!(r.kind, MemTaint::Balance | MemTaint::SwapOutput)),
            )
        };
    let target_tainted = target.contains_calldata();
    let transfers_balance = balance_transfer
        || value.contains_balance()
        || (func.kind == FunctionKind::Sweep
            && !sym_is_const_zero(value)
            && value.contains_balance());

    // 1. ArbitraryCallApprovalDrain (Critical)
    if func.kind == FunctionKind::Swap && target_tainted && payload_tainted {
        let allowed = state.facts.allowed_targets.iter().any(|key| {
            let target_offsets = target.calldata_offsets();
            let key_offsets = key.calldata_offsets();
            target_offsets.iter().any(|off| key_offsets.contains(off))
                || (target_offsets.contains(&None) && !key_offsets.is_empty())
        });
        let dangerous = sels.dangerous_selectors();
        let blocked_all = dangerous
            .iter()
            .all(|sel| state.facts.blocked_selectors.contains(sel));
        let self_pull = payload_is_self_pull_transfer_from(state, in_off_u64, in_size_u64, sels);
        if !allowed && !blocked_all && !self_pull {
            findings.insert(Finding {
                severity: "critical".into(),
                detector: "ArbitraryCallApprovalDrain".into(),
                function: func.name.clone(),
                selector: format!("0x{}", hex4(func.selector)),
                pc,
                detail: "caller-tainted CALL target and calldata payload without dominating allowlist or full ERC-20 selector blocklist".into(),
            });
        }
    }

    // 2. UnguardedSweepOrRefundTheft (High)
    let fixed_treasury_transfer =
        token_transfer_to_fixed_recipient(state, in_off_u64, in_size_u64, sels);
    if func.kind == FunctionKind::Sweep
        && transfers_balance
        && !state.facts.admin_auth
        && !state.facts.in_swap_lock
        && !fixed_treasury_transfer
    {
        findings.insert(Finding {
            severity: "high".into(),
                detector: "UnguardedSweepOrRefundTheft".into(),
            function: func.name.clone(),
            selector: format!("0x{}", hex4(func.selector)),
            pc,
            detail: "contract balance/ETH sweep or refund lacks dominating admin authorization or active swap-context lock".into(),
        });
    }

    // 3. SwapMissingMinOutOrDeadline (High): deadline must dominate every external call.
    if func.kind == FunctionKind::Swap {
        state_saw_swap_check(&state.facts, swap_missing);
    }

    // 4. UncheckedSwapCallOrEthRefundReentrancy (High): ETH refund must be lock-protected.
    let to_caller = target.contains_caller() && !target.contains_origin();
    let eth_refund = !sym_is_const_zero(value)
        && (to_caller || target.contains_calldata())
        && (value.contains_balance()
            || value.contains_calldata()
            || matches!(value, Sym::CallValue | Sym::Unknown));
    if matches!(func.kind, FunctionKind::Swap | FunctionKind::Sweep)
        && eth_refund
        && state.facts.active_locks.is_empty()
    {
        findings.insert(Finding {
            severity: "high".into(),
                detector: "UncheckedSwapCallOrEthRefundReentrancy".into(),
            function: func.name.clone(),
            selector: format!("0x{}", hex4(func.selector)),
            pc,
            detail: "ETH refund CALL violates CEI without a dominating legacy/OZ/Vyper/transient reentrancy lock".into(),
        });
    }
}

fn state_saw_swap_check(facts: &Facts, swap_missing: &mut BTreeSet<String>) {
    if !facts.deadline_checked {
        swap_missing.insert("deadline".into());
    }
}

fn finalize_pending_calls(
    state: &PathState,
    call_meta: &BTreeMap<u64, CallMeta>,
    func: &FuncInfo,
    findings: &mut BTreeSet<Finding>,
) {
    for id in &state.pending_calls {
        let Some(meta) = call_meta.get(id) else {
            continue;
        };
        if meta.report_unchecked {
            findings.insert(Finding {
                severity: "high".into(),
                detector: "UncheckedSwapCallOrEthRefundReentrancy".into(),
                function: func.name.clone(),
                selector: format!("0x{}", hex4(func.selector)),
                pc: meta.pc,
                detail: "external CALL success result is never checked with dominating ISZERO(success) revert".into(),
            });
        }
    }
}

struct FunctionAnalysis {
    findings: BTreeSet<Finding>,
}

#[allow(clippy::too_many_arguments)]
fn execute_step(
    insn: &Instruction,
    state: &mut PathState,
    func: &FuncInfo,
    sels: &SelectorSet,
    next_call_id: &mut u64,
    call_meta: &mut BTreeMap<u64, CallMeta>,
    findings: &mut BTreeSet<Finding>,
    swap_missing: &mut BTreeSet<String>,
) {
    let b = insn.opcode.byte;
    match b {
        0x5f => state.stack.push(Sym::Const([0u8; 32])),
        0x60..=0x7f => {
            let w = insn.imm_as_word32().unwrap_or([0u8; 32]);
            state.stack.push(Sym::Const(w));
        }
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            if state.stack.len() > depth {
                let v = state.stack[state.stack.len() - 1 - depth].clone();
                state.stack.push(v);
            } else {
                state.stack.push(Sym::Unknown);
            }
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = pop_sym(&mut state.stack);
        }
        0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17
        | 0x18 => {
            let a = pop_sym(&mut state.stack);
            let b2 = pop_sym(&mut state.stack);
            let op = match b {
                0x01 => "ADD",
                0x02 => "MUL",
                0x03 => "SUB",
                0x04 => "DIV",
                0x06 => "MOD",
                0x10 => "LT",
                0x11 => "GT",
                0x12 => "SLT",
                0x13 => "SGT",
                0x14 => "EQ",
                0x16 => "AND",
                0x17 => "OR",
                0x18 => "XOR",
                _ => "UNKNOWN",
            };
            state.stack.push(sym_bin(op, a, b2));
        }
        0x15 | 0x19 => {
            let a = pop_sym(&mut state.stack);
            let op = if b == 0x15 { "ISZERO" } else { "NOT" };
            state.stack.push(sym_unary(op, a));
        }
        0x1b..=0x1d => {
            let shift = pop_sym(&mut state.stack);
            let value = pop_sym(&mut state.stack);
            if b == 0x1c && sym_const_u64(&shift) == Some(224) && value.contains_calldata() {
                state
                    .stack
                    .push(bound_sym(Sym::SelectorValue(Box::new(value))));
            } else {
                let op = match b {
                    0x1b => "SHL",
                    0x1c => "SHR",
                    _ => "SAR",
                };
                state.stack.push(sym_bin(op, shift, value));
            }
        }
        0x20 => {
            let off = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            let mapping = if sym_const_u64(&off) == Some(0)
                && sym_const_u64(&size) == Some(0x40)
                && let (Some(first), Some(second)) = (
                    state.mem.words.get(&0).cloned(),
                    state.mem.words.get(&0x20).cloned(),
                ) {
                // Solidity: keccak256(key . slot)  -> key at 0, slot at 0x20.
                // Vyper:    keccak256(slot . key)  -> slot at 0, key at 0x20.
                let dynamic_first =
                    first.contains_calldata() || first.contains_caller() || first.contains_origin();
                let dynamic_second = second.contains_calldata()
                    || second.contains_caller()
                    || second.contains_origin();
                let (key, base) = if !dynamic_first && dynamic_second {
                    (second, first)
                } else {
                    (first, second)
                };
                Some(bound_sym(Sym::MappingSlot {
                    base: Box::new(base),
                    key: Box::new(key),
                }))
            } else {
                None
            };
            state.stack.push(mapping.unwrap_or(Sym::Unknown));
        }
        0x30 => state.stack.push(Sym::Address),
        0x31 => {
            let addr = pop_sym(&mut state.stack);
            if matches!(addr, Sym::Address) {
                state.stack.push(Sym::SelfBalance);
            } else if addr.contains_balance() {
                state.stack.push(Sym::BalanceRead);
            } else {
                state.stack.push(Sym::Unknown);
            }
        }
        0x32 => state.stack.push(Sym::Origin),
        0x33 => state.stack.push(Sym::Caller),
        0x34 => state.stack.push(Sym::CallValue),
        0x35 => {
            let off = pop_sym(&mut state.stack);
            let offset = sym_const_u64(&off);
            state.stack.push(Sym::Calldata { offset });
        }
        0x36 => {
            state.stack.push(Sym::Unknown);
        }
        0x37 => {
            // CALLDATACOPY(dest, offset, size)
            let dest = pop_sym(&mut state.stack);
            let _offset = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            match (sym_const_u64(&dest), sym_const_u64(&size)) {
                (Some(d), Some(sz)) => {
                    let end = d.saturating_add(sz);
                    state.mem.clear_words_overlapping(d, end);
                    state.mem.clear_bytes_in_range(d, end);
                    state.mem.add_range(d, end, MemTaint::CalldataPayload);
                }
                _ => {
                    state.mem.any_calldata_payload = true;
                    state.mem.invalidate_all();
                }
            }
        }
        0x39 => {
            let dest = pop_sym(&mut state.stack);
            let _offset = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            if let (Some(d), Some(sz)) = (sym_const_u64(&dest), sym_const_u64(&size)) {
                state
                    .mem
                    .add_range(d, d.saturating_add(sz), MemTaint::CalldataArg);
            }
        }
        0x3e => {
            // RETURNDATACOPY(dest, offset, size): mark received swap output
            let dest = pop_sym(&mut state.stack);
            let _offset = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            match (sym_const_u64(&dest), sym_const_u64(&size)) {
                (Some(d), Some(sz)) => {
                    let end = d.saturating_add(sz);
                    state.mem.clear_words_overlapping(d, end);
                    state.mem.clear_bytes_in_range(d, end);
                    if sz >= 32 {
                        state.mem.insert_word(d, Sym::SwapOutput);
                    }
                    state.mem.add_range(d, end, MemTaint::SwapOutput);
                }
                _ => {
                    state.mem.any_swap_output = true;
                    state.mem.invalidate_all();
                }
            }
        }
        0x42 => state.stack.push(Sym::Timestamp),
        0x47 => state.stack.push(Sym::SelfBalance),
        0x51 => {
            let off = pop_sym(&mut state.stack);
            if let Some(o) = sym_const_u64(&off) {
                let v = state.mem.words.get(&o).cloned().unwrap_or(Sym::Unknown);
                state.stack.push(v);
            } else {
                state.stack.push(Sym::Unknown);
            }
        }
        0x52 => {
            let off = pop_sym(&mut state.stack);
            let val = pop_sym(&mut state.stack);
            if let Some(o) = sym_const_u64(&off) {
                let end = o.saturating_add(32);
                state.mem.clear_words_overlapping(o, end);
                state.mem.clear_bytes_in_range(o, end);
                if let Sym::Const(w) = &val {
                    state.mem.write_const_bytes(o, w);
                }
                state.mem.insert_word(o, val.clone());
                state.mem.add_range(o, end, MemTaint::CalldataArg);
                if val.contains_calldata() {
                    state.mem.add_range(o, end, MemTaint::CalldataArg);
                }
                if val.contains_balance() {
                    state.mem.add_range(o, end, MemTaint::Balance);
                }
                if matches!(val, Sym::SwapOutput) || val.contains_output() {
                    state.mem.add_range(o, end, MemTaint::SwapOutput);
                }
                // Only overwrite/add CalldataArg when actual calldata is present.
                if !val.contains_calldata() {
                    state.mem.ranges.retain(|r| {
                        !(r.kind == MemTaint::CalldataArg && r.start < end && o < r.end)
                    });
                }
            }
        }
        0x53 => {
            let off = pop_sym(&mut state.stack);
            let val = pop_sym(&mut state.stack);
            if let Some(o) = sym_const_u64(&off) {
                state.mem.clear_words_overlapping(o, o.saturating_add(1));
                state.mem.clear_bytes_in_range(o, o.saturating_add(1));
                if let Sym::Const(w) = &val {
                    state.mem.bytes.insert(o, w[31]);
                }
                if val.contains_calldata() {
                    state
                        .mem
                        .add_range(o, o.saturating_add(1), MemTaint::CalldataArg);
                }
                if val.contains_balance() {
                    state
                        .mem
                        .add_range(o, o.saturating_add(1), MemTaint::Balance);
                }
            }
        }
        0x54 => {
            let slot = pop_sym(&mut state.stack);
            let key = match &slot {
                Sym::MappingSlot { key, .. } => Some(key.clone()),
                _ => None,
            };
            state.stack.push(bound_sym(Sym::StorageLoad {
                slot: Box::new(slot),
                key,
            }));
        }
        0x55 => {
            let slot = pop_sym(&mut state.stack);
            let value = pop_sym(&mut state.stack);
            update_lock_state(&mut state.facts, &slot, &value);
        }
        0x5c => {
            let slot = pop_sym(&mut state.stack);
            state
                .stack
                .push(bound_sym(Sym::TransientLoad(Box::new(slot))));
        }
        0x5d => {
            let slot = pop_sym(&mut state.stack);
            let value = pop_sym(&mut state.stack);
            update_lock_state(&mut state.facts, &slot, &value);
        }
        0x5e => {
            let dest = pop_sym(&mut state.stack);
            let src = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            if let (Some(d), Some(s), Some(sz)) = (
                sym_const_u64(&dest),
                sym_const_u64(&src),
                sym_const_u64(&size),
            ) {
                let src_end = s.saturating_add(sz);
                let dst_end = d.saturating_add(sz);
                state.mem.clear_words_overlapping(d, dst_end);
                state.mem.clear_bytes_in_range(d, dst_end);
                let copied: Vec<MemRange> = state
                    .mem
                    .ranges
                    .iter()
                    .filter(|r| r.start < src_end && s < r.end)
                    .map(|r| MemRange {
                        start: d.saturating_add(r.start.saturating_sub(s)),
                        end: d.saturating_add(r.end.saturating_sub(s)),
                        kind: r.kind.clone(),
                    })
                    .collect();
                for range in copied {
                    let kind = range.kind.clone();
                    state.mem.add_range(range.start, range.end, kind);
                }
            } else {
                state.mem.invalidate_all();
            }
        }
        0xf1 => {
            let gas = pop_sym(&mut state.stack);
            let target = pop_sym(&mut state.stack);
            let value = pop_sym(&mut state.stack);
            let in_off = pop_sym(&mut state.stack);
            let in_size = pop_sym(&mut state.stack);
            let out_off = pop_sym(&mut state.stack);
            let out_size = pop_sym(&mut state.stack);
            let _ = (gas, out_off, out_size);
            state.saw_external_call = true;
            call_event_findings(
                func,
                insn.pc,
                &target,
                &value,
                &in_off,
                &in_size,
                state,
                sels,
                findings,
                swap_missing,
            );
            let id = *next_call_id;
            *next_call_id += 1;
            call_meta.insert(
                id,
                CallMeta {
                    pc: insn.pc,
                    report_unchecked: matches!(func.kind, FunctionKind::Swap | FunctionKind::Sweep),
                },
            );
            state.pending_calls.insert(id);
            state.stack.push(Sym::CallResult(id));
        }
        0xfa => {
            let gas = pop_sym(&mut state.stack);
            let target = pop_sym(&mut state.stack);
            let in_off = pop_sym(&mut state.stack);
            let in_size = pop_sym(&mut state.stack);
            let out_off = pop_sym(&mut state.stack);
            let out_size = pop_sym(&mut state.stack);
            let _ = (target, out_off, out_size);
            let in_off_u = sym_const_u64(&in_off);
            let in_size_u = sym_const_u64(&in_size);
            let selector = in_off_u.and_then(|o| state.mem.selector_at(o));
            let has_address_arg = match (in_off_u, in_size_u) {
                (Some(off), Some(size)) => state.mem.word_contains_address_in_range(
                    off.saturating_add(4),
                    off.saturating_add(size),
                ),
                _ => false,
            };
            if selector == Some(sels.balance_of) && has_address_arg {
                state.stack.push(Sym::BalanceRead);
            } else {
                let _ = gas;
                state.stack.push(Sym::Unknown);
            }
        }
        0xf4 => {
            // DELEGATECALL does not move value; keep stack shape conservative.
            for _ in 0..6 {
                let _ = pop_sym(&mut state.stack);
            }
            state.stack.push(Sym::Unknown);
        }
        _ => {
            for _ in 0..insn.opcode.inputs {
                let _ = pop_sym(&mut state.stack);
            }
            for _ in 0..insn.opcode.outputs {
                state.stack.push(Sym::Unknown);
            }
        }
    }
    truncate_stack(&mut state.stack);
}

fn analyze_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    func: &FuncInfo,
    sels: &SelectorSet,
) -> FunctionAnalysis {
    let mut findings = BTreeSet::new();
    let mut swap_missing: BTreeSet<String> = BTreeSet::new();
    let mut call_meta: BTreeMap<u64, CallMeta> = BTreeMap::new();
    let mut next_call_id = 1u64;
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut queue: VecDeque<(usize, PathState)> = VecDeque::new();

    if !cfg.blocks.contains_key(&func.entry_pc) {
        return FunctionAnalysis { findings };
    }
    queue.push_back((func.entry_pc, PathState::new()));

    let mut steps = 0usize;
    const MAX_STEPS: usize = 24_000;
    const MAX_VISITS_PER_BLOCK: usize = 12;

    while let Some((pc, mut state)) = queue.pop_front() {
        if steps >= MAX_STEPS {
            break;
        }
        let count = visits.entry(pc).or_insert(0);
        if *count >= MAX_VISITS_PER_BLOCK {
            continue;
        }
        *count += 1;
        steps += 1;
        let Some(blk) = cfg.blocks.get(&pc) else {
            finalize_pending_calls(&state, &call_meta, func, &mut findings);
            continue;
        };
        let slice = &insns[blk.insn_start..blk.insn_end];
        let mut branch_handled = false;
        for insn in slice {
            let b = insn.opcode.byte;
            match b {
                0x56 => {
                    // JUMP: destination is popped, static edges already resolved.
                    let _ = pop_sym(&mut state.stack);
                    for edge in &blk.edges {
                        if !is_revert_sink(cfg, insns, edge.target_pc) {
                            queue.push_back((edge.target_pc, state.clone()));
                        }
                    }
                    branch_handled = true;
                    break;
                }
                0x57 => {
                    // JUMPI: pop destination then condition.
                    let _dest = pop_sym(&mut state.stack);
                    let cond = pop_sym(&mut state.stack);
                    let true_pc = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                        .map(|e| e.target_pc);
                    let false_pc = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                        .map(|e| e.target_pc);
                    for (target, truth) in [(true_pc, true), (false_pc, false)] {
                        let Some(target_pc) = target else {
                            continue;
                        };
                        if is_revert_sink(cfg, insns, target_pc) {
                            continue;
                        }
                        let mut next = state.clone();
                        let preds = passed_predicates(&cond, truth);
                        apply_predicates(&mut next, &preds, sels);
                        queue.push_back((target_pc, next));
                    }
                    branch_handled = true;
                    break;
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {
                    if matches!(b, 0x00 | 0xf3)
                        && func.kind == FunctionKind::Swap
                        && state.saw_external_call
                    {
                        if !state.facts.deadline_checked {
                            swap_missing.insert("deadline".into());
                        }
                        if !state.facts.min_out_checked {
                            swap_missing.insert("min_out".into());
                        }
                    }
                    finalize_pending_calls(&state, &call_meta, func, &mut findings);
                    branch_handled = true;
                    break;
                }
                _ => execute_step(
                    insn,
                    &mut state,
                    func,
                    sels,
                    &mut next_call_id,
                    &mut call_meta,
                    &mut findings,
                    &mut swap_missing,
                ),
            }
        }
        if branch_handled {
            continue;
        }
        // Non-terminating block end: follow CFG edges (normally fallthrough).
        let is_exit = blk.edges.is_empty();
        if is_exit {
            if func.kind == FunctionKind::Swap && state.saw_external_call {
                if !state.facts.deadline_checked {
                    swap_missing.insert("deadline".into());
                }
                if !state.facts.min_out_checked {
                    swap_missing.insert("min_out".into());
                }
            }
            finalize_pending_calls(&state, &call_meta, func, &mut findings);
        } else {
            for edge in &blk.edges {
                if !is_revert_sink(cfg, insns, edge.target_pc) {
                    queue.push_back((edge.target_pc, state.clone()));
                }
            }
        }
    }

    if !swap_missing.is_empty() {
        let detail = format!(
            "swap path missing dominating checks: {}",
            swap_missing.into_iter().collect::<Vec<_>>().join(", ")
        );
        findings.insert(Finding {
            severity: "high".into(),
            detector: "SwapMissingMinOutOrDeadline".into(),
            function: func.name.clone(),
            selector: format!("0x{}", hex4(func.selector)),
            pc: func.entry_pc,
            detail,
        });
    }

    FunctionAnalysis { findings }
}

// ---------------------------------------------------------------------------
// Deterministic JSON report
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ReportMetadata {
    compiler: Option<String>,
    compiler_version: Option<String>,
    tail_len: usize,
    keys: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ReportFunction {
    selector: String,
    entry_pc: usize,
    name: String,
    kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct SecurityReport {
    schema: String,
    codehash: String,
    executable_len: usize,
    metadata: Option<ReportMetadata>,
    functions: Vec<ReportFunction>,
    findings: Vec<Finding>,
}

fn analyze_security(code: &[u8]) -> SecurityReport {
    let codehash = format!("0x{}", hex32(&keccak256(code)));
    let (exec, meta) = strip_metadata(code);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let sels = SelectorSet::new();
    let functions = discover_functions(&insns, &cfg, &sels);
    let mut findings = BTreeSet::new();
    for func in &functions {
        let analysis = analyze_function(&insns, &cfg, func, &sels);
        findings.extend(analysis.findings);
    }
    let mut ordered: Vec<Finding> = findings.into_iter().collect();
    ordered.sort();
    let report_functions = functions
        .iter()
        .map(|f| ReportFunction {
            selector: format!("0x{}", hex4(f.selector)),
            entry_pc: f.entry_pc,
            name: f.name.clone(),
            kind: match f.kind {
                FunctionKind::Swap => "swap".into(),
                FunctionKind::Sweep => "sweep".into(),
                FunctionKind::View => "view".into(),
                FunctionKind::Other => "other".into(),
            },
        })
        .collect();
    let report_meta = meta.map(|m| ReportMetadata {
        compiler: m.compiler,
        compiler_version: m.compiler_version,
        tail_len: m.tail_len,
        keys: m.keys,
    });
    SecurityReport {
        schema: "evm-atlas.stage3.dex-router-security.v1".into(),
        codehash,
        executable_len: exec.len(),
        metadata: report_meta,
        functions: report_functions,
        findings: ordered,
    }
}

fn analyze_security_json(code: &[u8]) -> String {
    let report = analyze_security(code);
    serde_json::to_string_pretty(&report).expect("report serializes")
}

fn findings_for<'a>(report: &'a SecurityReport, detector: &str) -> Vec<&'a Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.detector == detector)
        .collect()
}

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

fn build_vulnerable_arbitrary_call(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_clean_allowlist_router(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_clean_blocklist_router(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_selector_blocklist(&mut asm, sels, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_clean_hardcoded_target_router(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    let mut target = [0u8; 32];
    target[12..].copy_from_slice(&[0x11; 20]);
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_hardcoded_target_call(&mut asm, &target);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_clean_only_owner_sweep(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_only_owner(&mut asm, 0, "revert");
    emit_balance_of_this_call(&mut asm, sels);
    emit_token_transfer_call(&mut asm, sels, 4, 36, true, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_clean_in_swap_sweep(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    emit_balance_of_this_call(&mut asm, sels);
    emit_token_transfer_call(&mut asm, sels, 4, 36, true, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_vulnerable_sweep(sels: &SelectorSet, selector: [u8; 4]) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(selector, "body")]);
    emit_body(&mut asm, "body");
    emit_balance_of_this_call(&mut asm, sels);
    emit_token_transfer_call(&mut asm, sels, 4, 36, true, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_vulnerable_refund_eth(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_clean_refund_eth_locked(sels: &SelectorSet, legacy: bool) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    if legacy {
        emit_storage_reentrancy_lock(&mut asm, 5, 1, 2, "revert");
    } else {
        emit_transient_reentrancy_lock(&mut asm, 5, "revert");
    }
    emit_checked_refund_eth(&mut asm, "revert");
    // release lock after refund
    if legacy {
        asm.push_u64(1).push_u64(5).op(0x55);
    } else {
        asm.push_u64(0).push_u64(5).op(0x5d);
    }
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_clean_view_quote(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(
        &mut asm,
        &[(sels.quote, "quote"), (sels.get_amounts_out, "amounts")],
    );
    emit_body(&mut asm, "quote");
    emit_balance_of_this_call(&mut asm, sels);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_body(&mut asm, "amounts");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_clean_hardened_router(sels: &SelectorSet) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(
        &mut asm,
        &[
            (sels.swap_exact_tokens_for_tokens, "swap"),
            (sels.exact_input_single, "exact"),
            (sels.sweep_token, "sweep"),
            (sels.refund_eth, "refund"),
            (sels.quote, "quote"),
        ],
    );
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);

    emit_body(&mut asm, "exact");
    emit_storage_reentrancy_lock(&mut asm, 6, 2, 3, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_selector_blocklist(&mut asm, sels, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);

    emit_body(&mut asm, "sweep");
    emit_only_owner(&mut asm, 0, "revert");
    emit_balance_of_this_call(&mut asm, sels);
    emit_token_transfer_call(&mut asm, sels, 4, 36, true, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);

    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    emit_transient_reentrancy_lock(&mut asm, 5, "revert");
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);

    emit_body(&mut asm, "quote");
    emit_balance_of_this_call(&mut asm, sels);
    asm.push_u64(0).push_u64(0).op(0xf3);

    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn build_swap_variant(
    sels: &SelectorSet,
    with_deadline: bool,
    with_minout: bool,
    inverted_deadline: bool,
    inverted_minout: bool,
    post_return_deadline: bool,
    post_call_minout: bool,
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    if with_deadline {
        if inverted_deadline {
            emit_inverted_deadline_guard(&mut asm, 68, "revert");
        } else {
            emit_deadline_guard(&mut asm, 68, "revert");
        }
    }
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    if with_minout {
        if inverted_minout {
            emit_swap_minout_check(&mut asm, 36, "revert", true);
        } else {
            emit_swap_minout_check(&mut asm, 36, "revert", false);
        }
    }
    asm.push_u64(0).push_u64(0).op(0xf3);
    if post_return_deadline {
        // Dead after RETURN: reachable CFG must not credit this as dominating.
        emit_deadline_guard(&mut asm, 68, "revert_after");
        emit_revert_sink(&mut asm, "revert_after");
    }
    if post_call_minout {
        // Non-dominating helper block after return; also unreachable.
        asm.label("after_dead").op(0x5b).op(0x00);
    }
    emit_revert_sink(&mut asm, "revert");
    asm.finish()
}

fn append_cbor(code: &mut Vec<u8>, cbor: &[u8]) {
    code.extend_from_slice(cbor);
    code.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
}

fn solc_cbor_with_payload(payload: &[u8]) -> Vec<u8> {
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    let len = payload.len();
    if len < 24 {
        cbor.push(0x40 + len as u8);
    } else {
        cbor.push(0x58);
        cbor.push(len as u8);
    }
    cbor.extend_from_slice(payload);
    cbor
}

// ---------------------------------------------------------------------------
// Tests (offline, deterministic, no network)
// ---------------------------------------------------------------------------

#[test]
fn keccak256_matches_known_vectors() {
    let empty = keccak256(b"");
    assert_eq!(
        hex32(&empty),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex32(&keccak256(b"transfer(address,uint256)")),
        "a9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b"
    );
}

#[test]
fn selector_token_primitives_match_keccak() {
    let expected = [
        (SIG_TRANSFER, "a9059cbb"),
        (SIG_TRANSFER_FROM, "23b872dd"),
        (SIG_APPROVE, "095ea7b3"),
        (SIG_BALANCE_OF, "70a08231"),
        (SIG_PERMIT, "d505accf"),
    ];
    for (sig, want) in expected {
        assert_eq!(hex4(selector(sig)), want, "selector for {sig}");
    }
}

#[test]
fn selector_router_sweep_and_swap_entries_match_keccak() {
    let expected = [
        (SIG_SWEEP_TOKEN, "df2ab5bb"),
        (SIG_REFUND_ETH, "12210e8a"),
        (SIG_UNWRAP_WETH9, "49404b7c"),
        (SIG_RESCUE_FUNDS, "6ccae054"),
        (SIG_SWAP_EXACT_TOKENS_FOR_TOKENS, "38ed1739"),
        (SIG_EXACT_INPUT_SINGLE, "414bf389"),
        (SIG_SWAP, "d5bcb9b5"),
        (SIG_EXECUTE, "1cff79cd"),
        (SIG_UNOSWAP, "0502b1c5"),
        (SIG_MULTI_SWAP, "57501c0a"),
        (SIG_QUOTE, "b6466384"),
        (SIG_GET_AMOUNTS_OUT, "d06ca61f"),
        (SIG_GET_AMOUNTS_IN, "1f00ca74"),
    ];
    for (sig, want) in expected {
        assert_eq!(hex4(selector(sig)), want, "selector for {sig}");
    }
}

#[test]
fn selector_set_is_consistent_with_selector_function() {
    let s = SelectorSet::new();
    assert_eq!(s.sweep_token, selector(SIG_SWEEP_TOKEN));
    assert_eq!(s.refund_eth, selector(SIG_REFUND_ETH));
    assert_eq!(s.unwrap_weth9, selector(SIG_UNWRAP_WETH9));
    assert_eq!(s.transfer_from, selector(SIG_TRANSFER_FROM));
    assert_eq!(s.approve, selector(SIG_APPROVE));
    assert_eq!(s.permit, selector(SIG_PERMIT));
    assert_eq!(s.balance_of, selector(SIG_BALANCE_OF));
    assert_eq!(s.transfer, selector(SIG_TRANSFER));
    assert_eq!(s.exact_input_single, selector(SIG_EXACT_INPUT_SINGLE));
}

#[test]
fn dispatcher_resolution_uses_computed_selectors() {
    let sels = SelectorSet::new();
    let code = build_clean_allowlist_router(&sels);
    let report = analyze_security(&code);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(
        report.functions[0].selector,
        format!("0x{}", hex4(sels.swap_exact_tokens_for_tokens))
    );
    assert_eq!(report.functions[0].name, "swapExactTokensForTokens");
}

#[test]
fn vulnerable_arbitrary_call_is_detected_critical() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_vulnerable_arbitrary_call(&sels));
    let hits = findings_for(&report, "ArbitraryCallApprovalDrain");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "critical");
    assert_eq!(hits[0].function, "execute");
}

#[test]
fn allowlist_router_has_no_arbitrary_call_finding() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_clean_allowlist_router(&sels));
    assert!(findings_for(&report, "ArbitraryCallApprovalDrain").is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn selector_blocklist_router_has_no_arbitrary_call_finding() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_clean_blocklist_router(&sels));
    assert!(findings_for(&report, "ArbitraryCallApprovalDrain").is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn hardcoded_target_router_has_no_arbitrary_call_finding() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_clean_hardcoded_target_router(&sels));
    assert!(findings_for(&report, "ArbitraryCallApprovalDrain").is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn partial_selector_blocklist_still_flags_arbitrary_call() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    // Only block transferFrom, leaving approve/permit open.
    asm.push_u64(0).op(0x35).push_u64(0xe0).op(0x1c);
    asm.op(0x80)
        .push_selector(sels.transfer_from)
        .op(0x14)
        .jumpi("revert");
    asm.op(0x50);
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(findings_for(&report, "ArbitraryCallApprovalDrain").len(), 1);
}

#[test]
fn allowlist_guard_after_call_is_non_dominating() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(findings_for(&report, "ArbitraryCallApprovalDrain").len(), 1);
}

#[test]
fn origin_guard_does_not_satisfy_arbitrary_call_protection() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_origin_owner(&mut asm, 0, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(findings_for(&report, "ArbitraryCallApprovalDrain").len(), 1);
}

#[test]
fn unguarded_sweep_token_balance_theft_is_detected() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_vulnerable_sweep(&sels, sels.sweep_token));
    let hits = findings_for(&report, "UnguardedSweepOrRefundTheft");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "high");
    assert_eq!(hits[0].function, "sweepToken");
}

#[test]
fn unguarded_refund_eth_selfbalance_theft_is_detected() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_vulnerable_refund_eth(&sels));
    let hits = findings_for(&report, "UnguardedSweepOrRefundTheft");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].function, "refundETH");
}

#[test]
fn unguarded_unwrap_weth9_theft_is_detected() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_vulnerable_sweep(&sels, sels.unwrap_weth9));
    let hits = findings_for(&report, "UnguardedSweepOrRefundTheft");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].function, "unwrapWETH9");
}

#[test]
fn unguarded_rescue_funds_theft_is_detected() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_vulnerable_sweep(&sels, sels.rescue_funds));
    assert_eq!(
        findings_for(&report, "UnguardedSweepOrRefundTheft").len(),
        1
    );
}

#[test]
fn origin_owner_guard_on_sweep_is_rejected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_origin_owner(&mut asm, 0, "revert");
    emit_balance_of_this_call(&mut asm, &sels);
    emit_token_transfer_call(&mut asm, &sels, 4, 36, true, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        findings_for(&report, "UnguardedSweepOrRefundTheft").len(),
        1
    );
}

#[test]
fn inverted_owner_guard_on_sweep_is_rejected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_inverted_owner(&mut asm, 0, "revert");
    emit_balance_of_this_call(&mut asm, &sels);
    emit_token_transfer_call(&mut asm, &sels, 4, 36, true, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        findings_for(&report, "UnguardedSweepOrRefundTheft").len(),
        1
    );
}

#[test]
fn owner_guard_after_sweep_transfer_is_non_dominating() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_balance_of_this_call(&mut asm, &sels);
    emit_token_transfer_call(&mut asm, &sels, 4, 36, true, "revert");
    emit_only_owner(&mut asm, 0, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        findings_for(&report, "UnguardedSweepOrRefundTheft").len(),
        1
    );
}

#[test]
fn only_owner_sweep_is_clean() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_clean_only_owner_sweep(&sels));
    assert!(report.findings.is_empty());
}

#[test]
fn active_swap_context_lock_sweep_is_clean() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_clean_in_swap_sweep(&sels));
    assert!(report.findings.is_empty());
}

#[test]
fn swap_missing_min_out_is_detected() {
    let sels = SelectorSet::new();
    let code = build_swap_variant(&sels, true, false, false, false, false, false);
    let report = analyze_security(&code);
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("min_out"));
    assert!(!hits[0].detail.contains("deadline"));
}

#[test]
fn swap_missing_deadline_is_detected() {
    let sels = SelectorSet::new();
    let code = build_swap_variant(&sels, false, true, false, false, false, false);
    let report = analyze_security(&code);
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("deadline"));
    assert!(!hits[0].detail.contains("min_out"));
}

#[test]
fn swap_missing_both_deadline_and_min_out_is_detected() {
    let sels = SelectorSet::new();
    let code = build_swap_variant(&sels, false, false, false, false, false, false);
    let report = analyze_security(&code);
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("deadline"));
    assert!(hits[0].detail.contains("min_out"));
}

#[test]
fn inverted_deadline_polarity_is_detected() {
    let sels = SelectorSet::new();
    let code = build_swap_variant(&sels, true, true, true, false, false, false);
    let report = analyze_security(&code);
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("deadline"));
}

#[test]
fn inverted_min_out_polarity_is_detected() {
    let sels = SelectorSet::new();
    let code = build_swap_variant(&sels, true, true, false, true, false, false);
    let report = analyze_security(&code);
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("min_out"));
}

#[test]
fn post_return_deadline_check_is_not_credited() {
    let sels = SelectorSet::new();
    let code = build_swap_variant(&sels, false, true, false, false, true, false);
    let report = analyze_security(&code);
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("deadline"));
}

#[test]
fn clean_swap_with_dominating_checks_has_zero_findings() {
    let sels = SelectorSet::new();
    let code = build_swap_variant(&sels, true, true, false, false, false, false);
    let report = analyze_security(&code);
    assert!(report.findings.is_empty());
}

#[test]
fn unchecked_swap_call_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    // POP the success flag without checking it.
    asm.op(0x50);
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy"
                && f.detail.contains("success result")
        })
        .collect();
    assert_eq!(hits.len(), 1);
}

#[test]
fn inverted_call_success_check_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    // Wrong polarity: revert when success is true, continue on failure.
    asm.jumpi("revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy"
                && f.detail.contains("success result")
        })
        .collect();
    assert_eq!(hits.len(), 1);
}

#[test]
fn eth_refund_without_reentrancy_lock_is_detected() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_vulnerable_refund_eth(&sels));
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy" && f.detail.contains("CEI")
        })
        .collect();
    assert_eq!(hits.len(), 1);
}

#[test]
fn checked_locked_refund_eth_is_clean_transient() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_clean_refund_eth_locked(&sels, false));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn checked_locked_refund_eth_is_clean_legacy_oz_1_2() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_clean_refund_eth_locked(&sels, true));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn vyper_style_2_3_reentrancy_lock_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
    emit_body(&mut asm, "swap");
    emit_storage_reentrancy_lock(&mut asm, 6, 2, 3, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn transient_tload_tstore_lock_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 3, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn view_quote_and_get_amounts_out_have_zero_findings() {
    let sels = SelectorSet::new();
    let report = analyze_security(&build_clean_view_quote(&sels));
    assert!(report.findings.is_empty());
    assert_eq!(report.functions.len(), 2);
    assert!(report.functions.iter().all(|f| f.kind == "view"));
}

#[test]
fn hardened_router_control_yields_zero_findings() {
    let sels = SelectorSet::new();
    let code = build_clean_hardened_router(&sels);
    let report = analyze_security(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.functions.len(), 5);
    assert!(
        report
            .functions
            .iter()
            .any(|f| f.name == "sweepToken" && f.kind == "sweep")
    );
    assert!(
        report
            .functions
            .iter()
            .any(|f| f.name == "quote" && f.kind == "view")
    );
}

#[test]
fn cbor_metadata_with_malicious_bytecode_is_stripped() {
    let sels = SelectorSet::new();
    let mut code = build_clean_only_owner_sweep(&sels);
    let before = code.len();
    let mut malicious_payload = build_vulnerable_arbitrary_call(&sels);
    malicious_payload.truncate(240);
    append_cbor(&mut code, &solc_cbor_with_payload(&malicious_payload));
    let report = analyze_security(&code);
    assert_eq!(report.executable_len, before);
    assert!(report.metadata.is_some());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn dead_block_after_stop_is_ignored() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.op(0x00); // STOP: dead code below is unreachable
    emit_arbitrary_call(&mut asm, 4);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn unreachable_malicious_selector_body_is_ignored() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.quote, "quote")]);
    emit_body(&mut asm, "quote");
    asm.push_u64(0).push_u64(0).op(0xf3);
    // Malicious body not referenced by the dispatcher.
    asm.label("orphan").op(0x5b).op(0x50);
    emit_arbitrary_call(&mut asm, 4);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].name, "quote");
    assert!(report.findings.is_empty());
}

#[test]
fn malformed_cbor_tail_is_not_trusted_as_metadata() {
    let sels = SelectorSet::new();
    let mut code = build_clean_only_owner_sweep(&sels);
    // Trailing bytes that look like a length-prefixed tail but are not valid CBOR.
    let bogus = [0xff, 0xfe, 0xfd, 0x11, 0x22, 0x33];
    code.extend_from_slice(&bogus);
    code.extend_from_slice(&(bogus.len() as u16).to_be_bytes());
    let report = analyze_security(&code);
    assert!(report.findings.is_empty());
}

#[test]
fn json_report_is_deterministic_and_valid() {
    let sels = SelectorSet::new();
    let code = build_vulnerable_arbitrary_call(&sels);
    let first = analyze_security_json(&code);
    let second = analyze_security_json(&code);
    assert_eq!(first, second);
    let parsed: SecurityReport = serde_json::from_str(&first).expect("valid JSON report");
    assert_eq!(parsed.schema, "evm-atlas.stage3.dex-router-security.v1");
    assert_eq!(parsed.codehash, format!("0x{}", hex32(&keccak256(&code))));
    assert!(!parsed.findings.is_empty());
    assert!(parsed.findings[0].severity == "critical");
}

#[test]
fn json_report_escapes_metadata_strings() {
    let sels = SelectorSet::new();
    let mut code = build_clean_view_quote(&sels);
    // CBOR map with solc key plus an unknown key containing quotes/newline/backslash.
    let mut cbor = vec![0xa2, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x14];
    cbor.extend_from_slice(&[0x64, b'x', b'"', b'\n', b'\\', 0x00]);
    append_cbor(&mut code, &cbor);
    let json = analyze_security_json(&code);
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid escaped JSON");
    let keys = value["metadata"]["keys"].as_array().expect("keys array");
    assert!(keys.iter().any(|k| k.as_str() == Some("x\"\n\\")));
    assert!(json.contains("\\\""));
    assert!(json.contains("\\n"));
    assert!(json.contains("\\\\"));
}

#[test]
fn empty_and_truncated_bytecode_do_not_panic() {
    let empty = analyze_security(&[]);
    assert!(empty.functions.is_empty());
    assert!(empty.findings.is_empty());
    let truncated = analyze_security(&[0x63, 0x12, 0x34]); // truncated PUSH4
    assert!(truncated.findings.is_empty());
    let unknown = analyze_security(&[0x0c, 0x00]); // unknown opcode then STOP
    assert!(unknown.findings.is_empty());
}

#[test]
fn bounded_deep_stack_bytecode_is_fast_and_safe() {
    let mut code = Vec::new();
    code.push(0x60);
    code.push(0x01);
    for _ in 0..64 {
        code.push(0x80); // DUP1
        code.push(0x01); // ADD
    }
    code.push(0x00);
    let start = Instant::now();
    let report = analyze_security(&code);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24kib_bytecode_latency_under_one_second() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    // Add large deterministic straight-line padding inside the function.
    for i in 0..8200u64 {
        asm.push_u64((i % 251) + 1).op(0x50); // PUSH + POP
    }
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let code = asm.finish();
    assert!(code.len() >= 24 * 1024, "code len {}", code.len());
    let start = Instant::now();
    let report = analyze_security(&code);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn adversarial_loop_is_bounded() {
    let mut asm = Asm::new();
    asm.label("loop").op(0x5b);
    for _ in 0..32 {
        asm.push_u64(7).op(0x50);
    }
    asm.jump("loop");
    let code = asm.finish();
    let start = Instant::now();
    let report = analyze_security(&code);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
    assert!(report.findings.is_empty());
}

#[test]
fn findings_are_sorted_and_deduplicated() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let mut sorted = report.findings.clone();
    sorted.sort();
    assert_eq!(report.findings, sorted);
    // First finding is critical (highest severity).
    assert!(!report.findings.is_empty());
    assert_eq!(report.findings[0].severity, "critical");
}

#[test]
fn hardened_router_json_roundtrip_has_no_findings() {
    let sels = SelectorSet::new();
    let json = analyze_security_json(&build_clean_hardened_router(&sels));
    let parsed: SecurityReport = serde_json::from_str(&json).expect("roundtrip");
    assert!(parsed.findings.is_empty());
    assert!(parsed.metadata.is_none());
    assert_eq!(parsed.schema, "evm-atlas.stage3.dex-router-security.v1");
}

// ---------------------------------------------------------------------------
// Red-team adversarial regressions
// ---------------------------------------------------------------------------

#[test]
fn staticcall_caller_target_quote_has_no_approval_drain() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_staticcall_caller_target(&mut asm, 4);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(findings_for(&report, "ArbitraryCallApprovalDrain").is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn inverted_allowlist_polarity_flags_arbitrary_call() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_inverted_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(findings_for(&report, "ArbitraryCallApprovalDrain").len(), 1);
}

#[test]
fn partial_selector_blocklists_missing_any_dangerous_selector_flag() {
    let sels = SelectorSet::new();
    let combinations = [
        [sels.transfer_from, sels.approve], // permit open
        [sels.transfer_from, sels.permit],  // approve open
        [sels.approve, sels.permit],        // transferFrom open
    ];
    for blocked in combinations {
        let mut asm = Asm::new();
        emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
        emit_body(&mut asm, "execute");
        emit_transient_reentrancy_lock(&mut asm, 0, "revert");
        emit_deadline_guard(&mut asm, 68, "revert");
        asm.push_u64(0).op(0x35).push_u64(0xe0).op(0x1c);
        for bad in blocked {
            asm.op(0x80).push_selector(bad).op(0x14).jumpi("revert");
        }
        asm.op(0x50);
        emit_arbitrary_call(&mut asm, 4);
        emit_checked_call_result(&mut asm, "revert");
        emit_swap_minout_check(&mut asm, 36, "revert", false);
        asm.push_u64(0).push_u64(0).op(0xf3);
        emit_revert_sink(&mut asm, "revert");
        let report = analyze_security(&asm.finish());
        assert_eq!(
            findings_for(&report, "ArbitraryCallApprovalDrain").len(),
            1,
            "blocked set {blocked:?} must be insufficient"
        );
    }
}

#[test]
fn vyper_order_allowlist_mapping_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.exact_input_single, "exact")]);
    emit_body(&mut asm, "exact");
    emit_storage_reentrancy_lock(&mut asm, 6, 2, 3, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_vyper_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn leading_zero_push15_20_target_allowlist_is_clean() {
    let sels = SelectorSet::new();
    let immediates: [&[u8]; 2] = [
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3], // PUSH15 with leading zeros
        &[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44,
        ], // PUSH20
    ];
    for imm in immediates {
        let mut asm = Asm::new();
        emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
        emit_body(&mut asm, "swap");
        emit_transient_reentrancy_lock(&mut asm, 0, "revert");
        emit_deadline_guard(&mut asm, 68, "revert");
        emit_constant_target_allowlist(&mut asm, 4, imm, "revert");
        emit_arbitrary_call(&mut asm, 4);
        emit_checked_call_result(&mut asm, "revert");
        emit_swap_minout_check(&mut asm, 36, "revert", false);
        asm.push_u64(0).push_u64(0).op(0xf3);
        emit_revert_sink(&mut asm, "revert");
        let report = analyze_security(&asm.finish());
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

#[test]
fn transfer_from_caller_self_pull_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_self_pull_or_tainted_transfer_from(&mut asm, &sels, 4, true, 0, 100, 132);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(findings_for(&report, "ArbitraryCallApprovalDrain").is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn transfer_from_non_caller_mstore_payload_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    // Build the payload with MSTORE (not CALLDATACOPY) and a calldata-chosen `from`.
    emit_self_pull_or_tainted_transfer_from(&mut asm, &sels, 4, false, 164, 100, 132);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(findings_for(&report, "ArbitraryCallApprovalDrain").len(), 1);
}

#[test]
fn vyper_role_mapping_sweep_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_vyper_role_guard(&mut asm, 3, "revert");
    emit_balance_of_this_call(&mut asm, &sels);
    emit_token_transfer_call(&mut asm, &sels, 4, 36, true, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn leading_zero_push15_20_treasury_sweep_is_clean() {
    let sels = SelectorSet::new();
    let treasuries: [&[u8]; 2] = [
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa], // PUSH15 with leading zeros
        &[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef,
        ],
    ];
    for imm in treasuries {
        let mut asm = Asm::new();
        emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
        emit_body(&mut asm, "sweep");
        emit_sweep_transfer_to_treasury(&mut asm, &sels, 4, imm, "revert");
        asm.push_u64(0).push_u64(0).op(0xf3);
        emit_revert_sink(&mut asm, "revert");
        let report = analyze_security(&asm.finish());
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

#[test]
fn in_swap_storage_context_lock_sweep_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_in_swap_storage_lock_guard(&mut asm, 9, "revert");
    emit_balance_of_this_call(&mut asm, &sels);
    emit_token_transfer_call(&mut asm, &sels, 4, 36, true, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn in_swap_lock_after_sweep_transfer_is_non_dominating() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_balance_of_this_call(&mut asm, &sels);
    emit_token_transfer_call(&mut asm, &sels, 4, 36, true, "revert");
    emit_in_swap_storage_lock_guard(&mut asm, 9, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        findings_for(&report, "UnguardedSweepOrRefundTheft").len(),
        1
    );
}

#[test]
fn swap_success_style_deadline_iszero_gt_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap_exact_tokens_for_tokens, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_success_iszero_gt(&mut asm, 68, "ok_deadline");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn swap_success_style_deadline_iszero_lt_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_success_iszero_lt(&mut asm, 68, "ok_deadline");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn swap_success_style_minout_iszero_lt_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_minout_success_iszero_lt(&mut asm, 36, "ok_minout");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn swap_success_style_minout_gt_sub_one_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_minout_success_gt_sub_one(&mut asm, 36, "ok_minout");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn deadline_guard_after_swap_call_is_non_dominating() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("deadline"));
    assert!(!hits[0].detail.contains("min_out"));
}

#[test]
fn post_return_minout_check_is_not_credited() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    // Decoy minOut check after RETURN is unreachable.
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("min_out"));
    assert!(!hits[0].detail.contains("deadline"));
}

#[test]
fn decoy_dead_block_timestamp_guard_is_not_credited() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    asm.label("dead_decoy").op(0x5b);
    emit_deadline_success_iszero_gt(&mut asm, 68, "dead_ok");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let hits = findings_for(&report, "SwapMissingMinOutOrDeadline");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("deadline"));
    assert!(!hits[0].detail.contains("min_out"));
}

#[test]
fn inverted_storage_lock_polarity_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    // Inverted: revert when SLOAD(5) == 1, pass when != 1.
    asm.push_u64(5)
        .op(0x54)
        .push_u64(1)
        .op(0x14)
        .jumpi("revert");
    asm.push_u64(2).push_u64(5).op(0x55);
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let cei: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy" && f.detail.contains("CEI")
        })
        .collect();
    assert_eq!(cei.len(), 1, "{:?}", report.findings);
}

#[test]
fn mismatched_slot_lock_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    // Valid unlocked guard on slot 5, but lock write goes to slot 6.
    asm.push_u64(5)
        .op(0x54)
        .push_u64(1)
        .op(0x14)
        .op(0x15)
        .jumpi("revert");
    asm.push_u64(2).push_u64(6).op(0x55);
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let cei: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy" && f.detail.contains("CEI")
        })
        .collect();
    assert_eq!(cei.len(), 1, "{:?}", report.findings);
}

#[test]
fn write_only_sstore_decoy_lock_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    // Write a lock value without any unlocked guard.
    asm.push_u64(2).push_u64(5).op(0x55);
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let cei: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy" && f.detail.contains("CEI")
        })
        .collect();
    assert_eq!(cei.len(), 1, "{:?}", report.findings);
}

#[test]
fn same_value_storage_lock_write_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    // Guard SLOAD(5) == 1 then write the same unlocked value 1: no lock acquired.
    emit_storage_reentrancy_lock(&mut asm, 5, 1, 1, "revert");
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let cei: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy" && f.detail.contains("CEI")
        })
        .collect();
    assert_eq!(cei.len(), 1, "{:?}", report.findings);
}

#[test]
fn released_transient_lock_before_refund_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    emit_transient_reentrancy_lock(&mut asm, 5, "revert");
    // Release before the ETH refund.
    asm.push_u64(0).push_u64(5).op(0x5d);
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let cei: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy" && f.detail.contains("CEI")
        })
        .collect();
    assert_eq!(cei.len(), 1, "{:?}", report.findings);
}

#[test]
fn legacy_zero_one_storage_lock_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    emit_storage_reentrancy_lock(&mut asm, 5, 0, 1, "revert");
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn call_success_ne_zero_guard_is_clean() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.swap, "swap")]);
    emit_body(&mut asm, "swap");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    emit_allowlist_guard(&mut asm, 4, 7, "revert");
    emit_arbitrary_call(&mut asm, 4);
    emit_call_success_ne_zero_guard(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn unchecked_refund_eth_call_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    emit_transient_reentrancy_lock(&mut asm, 5, "revert");
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(0)
        .push_u64(0)
        .op(0x47)
        .op(0x33)
        .op(0x5a)
        .op(0xf1);
    asm.op(0x50); // POP unchecked success
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy"
                && f.detail.contains("success result")
        })
        .collect();
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
}

#[test]
fn masked_caller_eth_refund_without_lock_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(0)
        .push_u64(0)
        .op(0x47)
        .push_raw(&[0xff; 20])
        .op(0x33)
        .op(0x16)
        .op(0x5a)
        .op(0xf1);
    emit_checked_call_result(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let cei: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy" && f.detail.contains("CEI")
        })
        .collect();
    assert_eq!(cei.len(), 1, "{:?}", report.findings);
}

#[test]
fn const_shift_left_and_right_are_exact() {
    let mut selector_word = [0u8; 32];
    selector_word[28..].copy_from_slice(&[0x70, 0xa0, 0x82, 0x31]);
    let shifted = const_shl(&selector_word, 224);
    assert_eq!(&shifted[0..4], &selector_word[28..32]);
    assert!(shifted[4..].iter().all(|&b| b == 0));
    let value = const_from_u64(0x1234_5678);
    assert_eq!(const_shr(&const_shl(&value, 32), 32), value);
    assert_eq!(const_shl(&const_from_u64(u64::MAX), 256), [0u8; 32]);
    assert_eq!(const_shr(&const_from_u64(u64::MAX), 256), [0u8; 32]);
}

#[test]
fn mcopy_with_huge_offsets_does_not_panic() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    let max = 0xffff_ffff_ffff_ffffu64;
    asm.push_u64(max).push_u64(max).push_u64(max).op(0x5e); // MCOPY
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn deep_symbolic_expression_does_not_blow_up() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    asm.push_u64(0).op(0x35); // CALLDATALOAD(0)
    for _ in 0..80 {
        asm.op(0x80).op(0x01); // DUP1 ADD
    }
    asm.op(0x50); // POP
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let code = asm.finish();
    let start = Instant::now();
    let report = analyze_security(&code);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn adversarial_24kib_symbolic_chain_latency_under_one_second() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    asm.push_u64(0).op(0x35); // CALLDATALOAD(0)
    for _ in 0..12_400 {
        asm.op(0x80).op(0x01); // DUP1 ADD
    }
    asm.op(0x50).op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let code = asm.finish();
    assert!(code.len() >= 24 * 1024, "code len {}", code.len());
    let start = Instant::now();
    let report = analyze_security(&code);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn malformed_cbor_tail_preserves_executable_len() {
    let sels = SelectorSet::new();
    let mut code = build_clean_view_quote(&sels);
    let original_len = code.len();
    let bogus = [0xff, 0xfe, 0xfd, 0x11, 0x22, 0x33];
    code.extend_from_slice(&bogus);
    code.extend_from_slice(&(bogus.len() as u16).to_be_bytes());
    let report = analyze_security(&code);
    assert_eq!(report.executable_len, code.len());
    assert!(report.metadata.is_none());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(original_len < report.executable_len);
}

#[test]
fn calldatacopy_overwriting_self_pull_payload_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.execute, "execute")]);
    emit_body(&mut asm, "execute");
    emit_transient_reentrancy_lock(&mut asm, 0, "revert");
    emit_deadline_guard(&mut asm, 68, "revert");
    // Build a supposedly safe transferFrom(CALLER, ...) payload ...
    asm.push_selector(sels.transfer_from)
        .push_u64(0xe0)
        .op(0x1b)
        .push_u64(0)
        .op(0x52);
    asm.op(0x33).push_u64(4).op(0x52);
    asm.push_u64(100).op(0x35).push_u64(36).op(0x52);
    asm.push_u64(132).op(0x35).push_u64(68).op(0x52);
    // ... then overwrite it with attacker-controlled calldata before the CALL.
    asm.push_u64(100).push_u64(0).push_u64(0).op(0x37);
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(100)
        .push_u64(0)
        .push_u64(0)
        .push_u64(4)
        .op(0x35)
        .op(0x5a)
        .op(0xf1);
    emit_checked_call_result(&mut asm, "revert");
    emit_swap_minout_check(&mut asm, 36, "revert", false);
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        findings_for(&report, "ArbitraryCallApprovalDrain").len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn calldatacopy_overwriting_fixed_treasury_recipient_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.sweep_token, "sweep")]);
    emit_body(&mut asm, "sweep");
    emit_balance_of_this_call(&mut asm, &sels);
    asm.push_selector(sels.transfer)
        .push_u64(0xe0)
        .op(0x1b)
        .push_u64(0)
        .op(0x52);
    asm.push_raw(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde])
        .push_u64(4)
        .op(0x52);
    // Overwrite the recipient with attacker-controlled calldata.
    asm.push_u64(32).push_u64(0).push_u64(4).op(0x37);
    asm.push_u64(36).op(0x52); // amount = balanceOf(this)
    asm.push_u64(0)
        .push_u64(0)
        .push_u64(68)
        .push_u64(0)
        .push_u64(0)
        .push_u64(4)
        .op(0x35)
        .op(0x5a)
        .op(0xf1);
    emit_checked_call_result(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        findings_for(&report, "UnguardedSweepOrRefundTheft").len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn symbolic_lock_value_write_is_detected() {
    let sels = SelectorSet::new();
    let mut asm = Asm::new();
    emit_dispatch(&mut asm, &[(sels.refund_eth, "refund")]);
    emit_body(&mut asm, "refund");
    emit_in_swap_lock_guard(&mut asm, 9, "revert");
    // Valid unlocked guard on slot 5, but attacker controls the written lock value.
    asm.push_u64(5)
        .op(0x54)
        .push_u64(1)
        .op(0x14)
        .op(0x15)
        .jumpi("revert");
    asm.push_u64(4).op(0x35).push_u64(5).op(0x55);
    emit_checked_refund_eth(&mut asm, "revert");
    asm.push_u64(0).push_u64(0).op(0xf3);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_security(&asm.finish());
    let cei: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.detector == "UncheckedSwapCallOrEthRefundReentrancy" && f.detail.contains("CEI")
        })
        .collect();
    assert_eq!(cei.len(), 1, "{:?}", report.findings);
}
