//! End-to-end recovery matrix for realistic hand-assembled Solidity & Vyper contracts.
//!
//! Each fixture is synthesized with a tiny self-contained bytecode builder (labels and
//! `PUSH2` fixups only) and exercised through the public `evm-re` pipeline:
//! `analyze_bytecode` + `emit_solidity_skeleton`.

use evm_re::emit::emit_solidity_skeleton;
use evm_re::selector::{EventTopic, FunctionEntry, Mutability};
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const EIP1967_IMPL_SLOT: &str = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1822_PROXIABLE_SLOT: &str =
    "c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";

/// Minimal assembler with named labels emitted as `JUMPDEST` and patched `PUSH2` targets.
struct CodeBuilder {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl CodeBuilder {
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

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    /// Emit the smallest `PUSHn` for `bytes` (1..=32 bytes).
    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.op(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push1(&mut self, value: u8) {
        self.op(0x60);
        self.op(value);
    }

    /// Emit `PUSH2 <label>`; the two-byte target is patched in `finish`.
    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let offset = self.code.len();
        self.raw(&[0, 0]);
        self.fixups.push((offset, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        assert!(
            self.labels
                .insert(name.to_string(), self.code.len())
                .is_none()
        );
        self.op(0x5b); // JUMPDEST
    }

    fn finish(self) -> Vec<u8> {
        let Self {
            mut code,
            labels,
            fixups,
        } = self;
        for (offset, label) in fixups {
            let target = *labels
                .get(&label)
                .unwrap_or_else(|| panic!("undefined label {label}"));
            assert!(target <= u16::MAX as usize);
            code[offset..offset + 2].copy_from_slice(&(target as u16).to_be_bytes());
        }
        code
    }
}

fn selector_bytes(signature: &str) -> [u8; 4] {
    let hex = selector_hex(signature);
    let bytes = decode_hex_bytecode(&hex).expect("valid selector hex");
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn selector_hex(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

fn topic32(signature: &str) -> [u8; 32] {
    let bytes = decode_hex_bytecode(&keccak256_hex(signature.as_bytes())).expect("valid hash hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn find_function<'a>(analysis: &'a ContractAnalysis, selector: &str) -> &'a FunctionEntry {
    analysis
        .dispatch
        .functions
        .iter()
        .find(|f| f.selector == selector)
        .unwrap_or_else(|| panic!("missing recovered selector {selector}"))
}

fn find_event<'a>(analysis: &'a ContractAnalysis, topic0: &str) -> &'a EventTopic {
    analysis
        .dispatch
        .events
        .iter()
        .find(|e| e.topic0 == topic0)
        .unwrap_or_else(|| panic!("missing recovered event topic {topic0}"))
}

fn start_guarded_body(builder: &mut CodeBuilder, name: &str) {
    builder.label(name);
    builder.op(0x34); // CALLVALUE
    builder.op(0x15); // ISZERO
    builder.push_label(&format!("{name}_ok"));
    builder.op(0x57); // JUMPI
    builder.raw(&[0x5f, 0x5f, 0xfd]); // PUSH0 PUSH0 REVERT (fallthrough)
    builder.label(&format!("{name}_ok"));
}

/// Write `keccak256(msg.sender || base_slot)` onto the stack, preserving stack items below.
fn push_caller_mapping_slot(builder: &mut CodeBuilder, base_slot: u8) {
    builder.op(0x33); // CALLER
    builder.op(0x5f); // PUSH0
    builder.op(0x52); // MSTORE(0, msg.sender)
    builder.push1(base_slot);
    builder.push1(0x20);
    builder.op(0x52); // MSTORE(0x20, base_slot)
    builder.push1(0x40);
    builder.op(0x5f);
    builder.op(0x20); // KECCAK256(0x00, 0x40)
}

/// Write `keccak256(calldata[offset] || base_slot)` onto the stack.
fn push_calldata_mapping_slot(builder: &mut CodeBuilder, offset: u8, base_slot: u8) {
    builder.push1(offset);
    builder.op(0x35); // CALLDATALOAD(key)
    builder.op(0x5f);
    builder.op(0x52); // MSTORE(0x00, key)
    builder.push1(base_slot);
    builder.push1(0x20);
    builder.op(0x52); // MSTORE(0x20, base_slot)
    builder.push1(0x40);
    builder.op(0x5f);
    builder.op(0x20); // KECCAK256(0x00, 0x40)
}

fn emit_log(builder: &mut CodeBuilder, arity: u8, event_signature: &str) {
    assert!((1..=4).contains(&arity));
    for _ in 1..arity {
        builder.op(0x5f); // indexed topics (values are irrelevant to topic0 recovery)
    }
    builder.push_bytes(&topic32(event_signature)); // topic0
    builder.op(0x5f); // size
    builder.op(0x5f); // offset
    builder.op(0xa0 + arity); // LOGn
}

fn emit_log3(builder: &mut CodeBuilder, event_signature: &str) {
    emit_log(builder, 3, event_signature);
}

/// Shared internal CALLVALUE guard trampoline used by `--via-ir` style bodies: the caller
/// pushes its continuation PC and the helper entry before `JUMP`, and the helper returns via a
/// dynamic `JUMP` that RC-CFA resolves.
fn start_shared_guard_body(builder: &mut CodeBuilder, name: &str) {
    builder.label(&format!("{name}_entry"));
    builder.push_label(&format!("{name}_ret"));
    builder.push_label("check_value");
    builder.op(0x56); // JUMP
    builder.label(&format!("{name}_ret"));
}

fn solc_0_8_26_metadata() -> Vec<u8> {
    // CBOR map { "ipfs": h'..'(34 bytes), "solc": h'00081a' }
    let mut tail = vec![0xa2, 0x64];
    tail.extend_from_slice(b"ipfs");
    tail.extend_from_slice(&[0x58, 0x22]);
    tail.extend_from_slice(&[0x12; 34]);
    tail.extend_from_slice(&[0x64]);
    tail.extend_from_slice(b"solc");
    tail.extend_from_slice(&[0x43, 0x00, 0x08, 0x1a]); // 0.8.26
    let cbor_len = tail.len() as u16;
    tail.extend_from_slice(&cbor_len.to_be_bytes());
    tail
}

fn vyper_0_3_10_metadata_with_immutable() -> Vec<u8> {
    // Top-level CBOR array: [ { "vyper": [0, 3, 10] } ]
    let mut tail = vec![0x81, 0xa1, 0x65];
    tail.extend_from_slice(b"vyper");
    tail.extend_from_slice(&[0x83, 0x00, 0x03, 0x0a]);
    let cbor_len = tail.len() as u16;
    tail.extend_from_slice(&cbor_len.to_be_bytes());
    // Vyper >=0.3.10 appends 32-byte constructor immutables after the CBOR payload.
    tail.extend_from_slice(&[0xaa; 32]);
    tail
}

fn build_erc20() -> Vec<u8> {
    let mut b = CodeBuilder::new();

    // CALLDATASIZE < 4 -> revert
    b.raw(&[0x60, 0x04, 0x36, 0x10]);
    b.push_label("revert");
    b.op(0x57);

    // PUSH0 CALLDATALOAD PUSH1 0xe0 SHR
    b.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);

    let dispatcher = [
        ("totalSupply()", "total_supply"),
        ("balanceOf(address)", "balance_of"),
        ("transfer(address,uint256)", "transfer"),
        ("approve(address,uint256)", "approve"),
        ("deposit()", "deposit"),
        ("add(uint256,uint256)", "add"),
    ];
    for (signature, body) in dispatcher {
        b.op(0x80); // DUP1
        b.push_bytes(&selector_bytes(signature));
        b.op(0x14); // EQ
        b.push_label(body);
        b.op(0x57); // JUMPI
    }

    b.label("revert");
    b.raw(&[0x5f, 0x5f, 0xfd]);

    // totalSupply(): SLOAD(0)
    start_guarded_body(&mut b, "total_supply");
    b.raw(&[0x5f, 0x54, 0x00]); // PUSH0 SLOAD STOP

    // balanceOf(address): mapping base slot 2 read
    start_guarded_body(&mut b, "balance_of");
    b.raw(&[0x60, 0x04, 0x35]); // PUSH1 4 CALLDATALOAD
    b.raw(&[0x5f, 0x52]); // PUSH0 MSTORE
    b.push1(0x02);
    b.push1(0x20);
    b.op(0x52);
    b.raw(&[0x60, 0x40, 0x5f, 0x20]); // KECCAK256(0x00, 0x40)
    b.raw(&[0x54, 0x00]); // SLOAD STOP

    // transfer(address,uint256): mapping base slot 2 read + write, LOG3 Transfer
    start_guarded_body(&mut b, "transfer");
    push_caller_mapping_slot(&mut b, 0x02);
    b.raw(&[0x54, 0x50]); // SLOAD POP
    b.push1(0x01);
    push_caller_mapping_slot(&mut b, 0x02);
    b.op(0x55); // SSTORE
    emit_log3(&mut b, "Transfer(address,address,uint256)");
    b.op(0x00); // STOP

    // approve(address,uint256): mapping base slot 3 write, LOG3 Approval
    start_guarded_body(&mut b, "approve");
    b.push1(0x01);
    push_caller_mapping_slot(&mut b, 0x03);
    b.op(0x55); // SSTORE
    emit_log3(&mut b, "Approval(address,address,uint256)");
    b.op(0x00); // STOP

    // deposit(): payable, no CALLVALUE guard
    b.label("deposit");
    b.raw(&[0x34, 0x50, 0x00]); // CALLVALUE POP STOP

    // add(uint256,uint256): pure arithmetic helper
    start_guarded_body(&mut b, "add");
    b.raw(&[0x60, 0x04, 0x35]); // PUSH1 4 CALLDATALOAD
    b.raw(&[0x60, 0x24, 0x35]); // PUSH1 36 CALLDATALOAD
    b.raw(&[0x01, 0x00]); // ADD STOP

    let mut bytecode = b.finish();
    bytecode.extend_from_slice(&solc_0_8_26_metadata());
    bytecode
}

fn build_erc721() -> Vec<u8> {
    let mut b = CodeBuilder::new();

    b.raw(&[0x60, 0x04, 0x36, 0x10]);
    b.push_label("revert");
    b.op(0x57);

    b.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);
    for (signature, body) in [
        ("supportsInterface(bytes4)", "supports_interface"),
        ("ownerOf(uint256)", "owner_of"),
        ("transferFrom(address,address,uint256)", "transfer_from"),
        ("setApprovalForAll(address,bool)", "set_approval_for_all"),
    ] {
        b.op(0x80);
        b.push_bytes(&selector_bytes(signature));
        b.op(0x14);
        b.push_label(body);
        b.op(0x57);
    }
    b.label("revert");
    b.raw(&[0x5f, 0x5f, 0xfd]);

    // supportsInterface(bytes4): pure (calldata-only boolean computation, no storage/state reads)
    start_guarded_body(&mut b, "supports_interface");
    b.raw(&[0x60, 0x04, 0x35]); // PUSH1 4 CALLDATALOAD
    b.raw(&[0x60, 0x00, 0x52]); // MSTORE(0x00, interfaceId)
    b.raw(&[0x60, 0x20, 0x60, 0x00, 0xf3]); // RETURN(0x00, 0x20)

    // ownerOf(uint256): mapping base slot 2 read
    start_guarded_body(&mut b, "owner_of");
    push_calldata_mapping_slot(&mut b, 0x04, 0x02);
    b.raw(&[0x54, 0x50, 0x00]); // SLOAD POP STOP

    // transferFrom(address,address,uint256): mapping base slot 2 write + LOG4 Transfer
    start_guarded_body(&mut b, "transfer_from");
    b.push1(0x01);
    push_calldata_mapping_slot(&mut b, 0x44, 0x02); // tokenId at calldata[4 + 64]
    b.op(0x55); // SSTORE
    emit_log(&mut b, 4, "Transfer(address,address,uint256)");
    b.op(0x00);

    // setApprovalForAll(address,bool): mapping base slot 3 write + LOG3 ApprovalForAll
    start_guarded_body(&mut b, "set_approval_for_all");
    b.push1(0x01);
    push_caller_mapping_slot(&mut b, 0x03);
    b.op(0x55); // SSTORE
    emit_log(&mut b, 3, "ApprovalForAll(address,address,bool)");
    b.op(0x00);

    let mut bytecode = b.finish();
    bytecode.extend_from_slice(&solc_0_8_26_metadata());
    bytecode
}

fn build_erc4626_vault() -> Vec<u8> {
    let mut b = CodeBuilder::new();

    b.raw(&[0x60, 0x04, 0x36, 0x10]);
    b.push_label("revert");
    b.op(0x57);

    b.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);
    for (signature, body) in [
        ("asset()", "asset"),
        ("totalAssets()", "total_assets"),
        ("deposit(uint256,address)", "deposit"),
        ("withdraw(uint256,address,address)", "withdraw"),
    ] {
        b.op(0x80);
        b.push_bytes(&selector_bytes(signature));
        b.op(0x14);
        b.push_label(body);
        b.op(0x57);
    }
    b.label("revert");
    b.raw(&[0x5f, 0x5f, 0xfd]);

    // asset(): static slot 0 read
    start_guarded_body(&mut b, "asset");
    b.raw(&[0x5f, 0x54, 0x50, 0x00]); // PUSH0 SLOAD POP STOP

    // totalAssets(): static slot 1 read
    start_guarded_body(&mut b, "total_assets");
    b.raw(&[0x60, 0x01, 0x54, 0x50, 0x00]); // PUSH1 1 SLOAD POP STOP

    // deposit(uint256,address): mapping base slot 2 write + totalAssets slot 1 write + LOG3 Deposit
    start_guarded_body(&mut b, "deposit");
    b.raw(&[0x60, 0x04, 0x35, 0x50]); // assets arg at calldata[4]
    b.push1(0x01);
    push_calldata_mapping_slot(&mut b, 0x24, 0x02); // receiver at calldata[36]
    b.op(0x55); // SSTORE mapping slot 2
    b.push1(0x01);
    b.push1(0x01);
    b.op(0x55); // SSTORE slot 1
    emit_log(&mut b, 3, "Deposit(address,address,uint256,uint256)");
    b.op(0x00);

    // withdraw(uint256,address,address): mapping base slot 2 read/write + LOG4 Withdraw
    start_guarded_body(&mut b, "withdraw");
    b.raw(&[0x60, 0x04, 0x35, 0x50]); // assets arg at calldata[4]
    push_calldata_mapping_slot(&mut b, 0x24, 0x02); // receiver at calldata[36]
    b.raw(&[0x54, 0x50]); // SLOAD POP
    b.push1(0x01);
    push_calldata_mapping_slot(&mut b, 0x44, 0x02); // owner at calldata[68]
    b.op(0x55); // SSTORE mapping slot 2
    emit_log(
        &mut b,
        4,
        "Withdraw(address,address,address,uint256,uint256)",
    );
    b.op(0x00);

    let mut bytecode = b.finish();
    bytecode.extend_from_slice(&solc_0_8_26_metadata());
    bytecode
}

fn build_via_ir_binary_dispatch() -> Vec<u8> {
    let mut b = CodeBuilder::new();

    // CALLDATASIZE < 4 -> revert
    b.raw(&[0x60, 0x04, 0x36, 0x10]);
    b.push_label("revert");
    b.op(0x57);

    // SHR(0xe0) selector extraction + root GT pivot (< balanceOf -> lower, else upper).
    b.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);
    b.op(0x80);
    b.push_bytes(&selector_bytes("balanceOf(address)"));
    b.op(0x11); // GT
    b.push_label("lower");
    b.op(0x57);

    // Upper half: LT pivot separates transfer (greater) from balanceOf (equal).
    b.label("upper");
    b.op(0x80);
    b.push_bytes(&selector_bytes("balanceOf(address)"));
    b.op(0x10); // LT
    b.push_label("cmp_transfer");
    b.op(0x57);

    b.label("cmp_balance");
    b.op(0x80);
    b.push_bytes(&selector_bytes("balanceOf(address)"));
    b.op(0x14);
    b.push_label("balance_of_entry");
    b.op(0x57);
    b.push_label("revert");
    b.op(0x56);

    b.label("cmp_transfer");
    b.op(0x80);
    b.push_bytes(&selector_bytes("transfer(address,uint256)"));
    b.op(0x14);
    b.push_label("transfer_entry");
    b.op(0x57);
    b.push_label("revert");
    b.op(0x56);

    // Lower half: GT pivot separates approve (less) from totalSupply (equal).
    b.label("lower");
    b.op(0x80);
    b.push_bytes(&selector_bytes("totalSupply()"));
    b.op(0x11); // GT
    b.push_label("cmp_approve");
    b.op(0x57);

    b.label("cmp_total_supply");
    b.op(0x80);
    b.push_bytes(&selector_bytes("totalSupply()"));
    b.op(0x14);
    b.push_label("total_supply_entry");
    b.op(0x57);
    b.push_label("revert");
    b.op(0x56);

    b.label("cmp_approve");
    b.op(0x80);
    b.push_bytes(&selector_bytes("approve(address,uint256)"));
    b.op(0x14);
    b.push_label("approve_entry");
    b.op(0x57);
    b.push_label("revert");
    b.op(0x56);

    b.label("revert");
    b.raw(&[0x5f, 0x5f, 0xfd]);

    // Shared internal CALLVALUE guard helper (callee returns via stack-passed continuation PC).
    b.label("check_value");
    b.op(0x34); // CALLVALUE
    b.op(0x15); // ISZERO
    b.push_label("check_value_ok");
    b.op(0x57); // JUMPI
    b.raw(&[0x5f, 0x5f, 0xfd]);
    b.label("check_value_ok");
    b.op(0x56); // JUMP (dynamic return)

    // totalSupply(): SLOAD(0)
    start_shared_guard_body(&mut b, "total_supply");
    b.raw(&[0x5f, 0x54, 0x00]); // PUSH0 SLOAD STOP

    // balanceOf(address): mapping base slot 2 read
    start_shared_guard_body(&mut b, "balance_of");
    push_calldata_mapping_slot(&mut b, 0x04, 0x02);
    b.raw(&[0x54, 0x00]); // SLOAD STOP

    // transfer(address,uint256): mapping base slot 2 write + LOG3 Transfer
    start_shared_guard_body(&mut b, "transfer");
    b.push1(0x01);
    push_caller_mapping_slot(&mut b, 0x02);
    b.op(0x55);
    emit_log(&mut b, 3, "Transfer(address,address,uint256)");
    b.op(0x00);

    // approve(address,uint256): mapping base slot 3 write + LOG3 Approval
    start_shared_guard_body(&mut b, "approve");
    b.push1(0x01);
    push_caller_mapping_slot(&mut b, 0x03);
    b.op(0x55);
    emit_log(&mut b, 3, "Approval(address,address,uint256)");
    b.op(0x00);

    b.finish()
}

fn build_mined_zero_xor_sub_dispatch() -> Vec<u8> {
    let mut b = CodeBuilder::new();

    // calldatasize() < 4
    b.raw(&[0x60, 0x04, 0x36, 0x10]);
    b.push_label("revert");
    b.op(0x57);

    // Selector extraction + mined zero-selector (`0x00000000`) check in the same block.
    b.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);
    b.op(0x80); // DUP1
    b.op(0x15); // ISZERO
    b.push_label("zero_body");
    b.op(0x57);

    // XOR + ISZERO equality idiom.
    b.label("dispatch_xor");
    b.op(0x80);
    b.push_bytes(&selector_bytes("totalSupply()"));
    b.op(0x18); // XOR
    b.op(0x15); // ISZERO
    b.push_label("total_supply_body");
    b.op(0x57);

    // SUB + ISZERO equality idiom.
    b.label("dispatch_sub");
    b.op(0x80);
    b.push_bytes(&selector_bytes("balanceOf(address)"));
    b.op(0x03); // SUB
    b.op(0x15); // ISZERO
    b.push_label("balance_body");
    b.op(0x57);

    // Non-inverted SUB: nonzero difference jumps to revert, equality falls through to body.
    b.label("dispatch_noninv");
    b.op(0x80);
    b.push_bytes(&selector_bytes("approve(address,uint256)"));
    b.op(0x03); // SUB
    b.push_label("revert");
    b.op(0x57);

    // approve(address,uint256): fallthrough body from non-inverted SUB comparison.
    start_guarded_body(&mut b, "approve_body");
    b.push1(0x01);
    push_caller_mapping_slot(&mut b, 0x03);
    b.op(0x55);
    emit_log(&mut b, 3, "Approval(address,address,uint256)");
    b.op(0x00);

    b.label("revert");
    b.raw(&[0x5f, 0x5f, 0xfd]);

    // Mined zero selector (`claim`): slot 0 write + LOG3 Transfer.
    start_guarded_body(&mut b, "zero_body");
    b.raw(&[0x60, 0x04, 0x35, 0x50]); // calldata arg at offset 4
    b.push1(0x01); // value
    b.push1(0x00); // slot 0
    b.op(0x55); // SSTORE
    emit_log(&mut b, 3, "Transfer(address,address,uint256)");
    b.op(0x00);

    // totalSupply(): slot 0 read
    start_guarded_body(&mut b, "total_supply_body");
    b.raw(&[0x5f, 0x54, 0x50, 0x00]); // PUSH0 SLOAD POP STOP

    // balanceOf(address): mapping base slot 2 read
    start_guarded_body(&mut b, "balance_body");
    push_calldata_mapping_slot(&mut b, 0x04, 0x02);
    b.raw(&[0x54, 0x50, 0x00]); // SLOAD POP STOP

    b.finish()
}

fn build_ownable_pausable() -> Vec<u8> {
    let mut b = CodeBuilder::new();

    // Global CALLVALUE == 0 guard shared by every external entrypoint below.
    b.raw(&[0x34, 0x15]); // CALLVALUE ISZERO
    b.push_label("dispatch");
    b.op(0x57); // JUMPI
    b.raw(&[0x5f, 0x5f, 0xfd]); // revert fallthrough
    b.label("dispatch");

    b.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]); // selector extraction
    let dispatcher = [
        ("owner()", "owner"),
        ("paused()", "paused"),
        ("transferOwnership(address)", "transfer_ownership"),
    ];
    for (signature, body) in dispatcher {
        b.op(0x80);
        b.push_bytes(&selector_bytes(signature));
        b.op(0x14);
        b.push_label(body);
        b.op(0x57);
    }
    b.label("revert");
    b.raw(&[0x5f, 0x5f, 0xfd]);

    // owner(): SLOAD(0)
    b.label("owner");
    b.raw(&[0x5f, 0x54, 0x00]); // PUSH0 SLOAD STOP

    // paused(): SLOAD(1)
    b.label("paused");
    b.raw(&[0x60, 0x01, 0x54, 0x00]); // PUSH1 1 SLOAD STOP

    // transferOwnership(address): SLOAD(0) owner check, SSTORE(0), LOG3 OwnershipTransferred
    b.label("transfer_ownership");
    b.raw(&[0x5f, 0x54]); // PUSH0 SLOAD (owner)
    b.op(0x33); // CALLER
    b.op(0x14); // EQ
    b.push_label("transfer_ownership_ok");
    b.op(0x57); // JUMPI
    b.raw(&[0x5f, 0x5f, 0xfd]); // not owner: revert
    b.label("transfer_ownership_ok");
    b.raw(&[0x60, 0x04, 0x35]); // PUSH1 4 CALLDATALOAD (new owner)
    b.op(0x5f);
    b.op(0x55); // SSTORE(0, newOwner)
    emit_log3(&mut b, "OwnershipTransferred(address,address)");
    b.op(0x00); // STOP

    b.finish()
}

fn build_vyper_contract() -> Vec<u8> {
    let mut b = CodeBuilder::new();

    // Memory-backed selector extraction: MSTORE(0, CALLDATALOAD(0) >> 224)
    b.raw(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x60, 0x00, 0x52]);

    // Constant-true helper skip: PUSH1 0; ISZERO; PUSH2 dispatch; JUMPI
    b.raw(&[0x60, 0x00, 0x15]);
    b.push_label("dispatch");
    b.op(0x57);

    // Internal helper region skipped by the constant-true jump.
    b.label("helper");
    b.raw(&[0x60, 0x00, 0x35, 0x50, 0x00]);

    b.label("dispatch");
    let dispatcher = [
        ("totalSupply()", "total_supply"),
        ("setValue(uint256)", "set_value"),
        ("deposit()", "deposit"),
    ];
    for (signature, body) in dispatcher {
        b.push_bytes(&selector_bytes(signature));
        b.raw(&[0x60, 0x00, 0x51]); // PUSH1 0 MLOAD
        b.op(0x14); // EQ
        b.push_label(body);
        b.op(0x57); // JUMPI
    }
    b.push_label("revert");
    b.op(0x56); // JUMP
    b.label("revert");
    b.raw(&[0x5f, 0x5f, 0xfd]);

    // totalSupply(): view with Vyper CALLVALUE check
    b.label("total_supply");
    b.raw(&[0x34]); // CALLVALUE
    b.push_label("revert");
    b.op(0x57); // if msg.value != 0 -> revert
    b.raw(&[0x5f, 0x54, 0x00]); // PUSH0 SLOAD STOP

    // setValue(uint256): nonpayable with Vyper CALLVALUE check
    b.label("set_value");
    b.raw(&[0x34]); // CALLVALUE
    b.push_label("revert");
    b.op(0x57);
    b.raw(&[0x60, 0x04, 0x35]); // PUSH1 4 CALLDATALOAD
    b.raw(&[0x60, 0x01, 0x55, 0x00]); // PUSH1 1 SSTORE STOP

    // deposit(): payable, no CALLVALUE guard
    b.label("deposit");
    b.raw(&[0x34, 0x50, 0x00]); // CALLVALUE POP STOP

    let mut bytecode = b.finish();
    bytecode.extend_from_slice(&vyper_0_3_10_metadata_with_immutable());
    bytecode
}

fn build_receive_vault() -> Vec<u8> {
    let mut b = CodeBuilder::new();
    b.raw(&[0x36, 0x15]); // CALLDATASIZE ISZERO
    b.push_label("receive_ok");
    b.op(0x57); // JUMPI
    b.raw(&[0x5f, 0x5f, 0xfd]); // non-empty calldata: revert
    b.label("receive_ok");
    b.raw(&[0x00]); // STOP
    b.finish()
}

fn build_pure_fallback_forwarder() -> Vec<u8> {
    let mut b = CodeBuilder::new();
    b.raw(&[0x36, 0x15]); // CALLDATASIZE ISZERO
    b.push_label("empty_return");
    b.op(0x57); // JUMPI
    b.raw(&[0x36, 0x5f, 0x5f, 0x37, 0x36, 0x5f, 0xf3]); // CALLDATACOPY + RETURN
    b.label("empty_return");
    b.raw(&[0x00]); // STOP
    b.finish()
}

fn build_delegatecall_proxy(slot_hex: &str) -> Vec<u8> {
    let slot = decode_hex_bytecode(slot_hex).expect("valid proxy slot hex");
    let mut code = vec![0x7f]; // PUSH32
    code.extend_from_slice(&slot);
    code.extend_from_slice(&[
        0x54, // SLOAD
        0x36, 0x5f, 0x5f, 0x37, // CALLDATACOPY(0, 0, calldatasize)
        0x5f, 0x5f, 0x36, 0x5f, 0x84, 0x5a,
        0xf4, // DELEGATECALL(gas, impl, 0, calldatasize, 0, 0)
        0x3d, 0x5f, 0x5f, 0x3e, // RETURNDATACOPY(0, 0, returndatasize)
        0x3d, 0x5f, 0xf3, // RETURNDATASIZE PUSH0 RETURN
    ]);
    code
}

fn build_diamond_proxy() -> Vec<u8> {
    let mut b = CodeBuilder::new();
    b.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]); // selector extraction
    for (signature, body) in [
        ("facets()", "facets"),
        ("facetAddress(bytes4)", "facet_address"),
    ] {
        b.op(0x80);
        b.push_bytes(&selector_bytes(signature));
        b.op(0x14);
        b.push_label(body);
        b.op(0x57);
    }
    b.label("fallback");
    b.raw(&[
        0x80, 0x54, // DUP1 SLOAD: facet stored at the slot named by the selector
        0x36, 0x5f, 0x5f, 0x37, // CALLDATACOPY(0, 0, calldatasize)
        0x5f, 0x5f, 0x36, 0x5f, 0x84, 0x5a,
        0xf4, // DELEGATECALL(gas, facet, 0, calldatasize, 0, 0)
        0x3d, 0x5f, 0x5f, 0x3e, // RETURNDATACOPY(0, 0, returndatasize)
        0x3d, 0x5f, 0xf3, // RETURN
    ]);
    b.label("facets");
    b.raw(&[0x5f, 0x5f, 0xf3]); // PUSH0 PUSH0 RETURN
    b.label("facet_address");
    b.raw(&[0x5f, 0x5f, 0xf3]);
    b.finish()
}

#[test]
fn erc20_solidity_end_to_end_matrix() {
    let bytecode = build_erc20();
    let (analysis, _, _) = analyze_bytecode(&bytecode);

    // Trailing solc CBOR metadata is parsed and stripped from executable code.
    let metadata = analysis.metadata.as_ref().expect("solc metadata parsed");
    assert_eq!(metadata.compiler.as_deref(), Some("solc"));
    assert_eq!(metadata.compiler_version.as_deref(), Some("0.8.26"));
    assert!(metadata.ipfs_hex.is_some());
    assert!(metadata.keys.iter().any(|k| k == "solc"));
    assert_eq!(analysis.exec_len + metadata.tail_len, analysis.raw_len);
    assert_eq!(analysis.raw_len, bytecode.len());

    // Exact recovered selectors and mutability classes.
    assert_eq!(analysis.dispatch.functions.len(), 6);
    let selectors: Vec<&str> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    assert_eq!(
        selectors,
        vec![
            "0x095ea7b3", // approve(address,uint256)
            "0x18160ddd", // totalSupply()
            "0x70a08231", // balanceOf(address)
            "0x771602f7", // add(uint256,uint256)
            "0xa9059cbb", // transfer(address,uint256)
            "0xd0e30db0", // deposit()
        ]
    );
    assert_eq!(
        find_function(&analysis, "0x18160ddd").mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, "0x70a08231").mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, "0xa9059cbb").mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        find_function(&analysis, "0x095ea7b3").mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        find_function(&analysis, "0xd0e30db0").mutability,
        Mutability::Payable
    );
    assert_eq!(
        find_function(&analysis, "0x771602f7").mutability,
        Mutability::Pure
    );
    assert_eq!(
        find_function(&analysis, "0x771602f7").selector,
        selector_hex("add(uint256,uint256)")
    );

    // Exact LOG3 event topic0s.
    let transfer_topic = keccak256_hex(b"Transfer(address,address,uint256)");
    let approval_topic = keccak256_hex(b"Approval(address,address,uint256)");
    assert_eq!(
        transfer_topic,
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
    assert_eq!(
        approval_topic,
        "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
    );
    assert_eq!(analysis.dispatch.events.len(), 2);
    assert_eq!(find_event(&analysis, &transfer_topic).log_arity, 3);
    assert_eq!(find_event(&analysis, &approval_topic).log_arity, 3);

    // Solidity mapping storage slots recovered via keccak256(key || slot).
    assert_eq!(analysis.symbolic.storage_slots.len(), 3);
    let slot0 = &analysis.symbolic.storage_slots[0];
    assert_eq!(slot0.slot, "0x0");
    assert!(!slot0.is_mapping);
    assert_eq!(slot0.access, evm_re::ir::StorageAccessKind::Read);
    let slot2 = &analysis.symbolic.storage_slots[1];
    assert_eq!(slot2.slot, "0x2");
    assert!(slot2.is_mapping);
    assert_eq!(slot2.access, evm_re::ir::StorageAccessKind::ReadWrite);
    let slot3 = &analysis.symbolic.storage_slots[2];
    assert_eq!(slot3.slot, "0x3");
    assert!(slot3.is_mapping);
    assert_eq!(slot3.access, evm_re::ir::StorageAccessKind::Write);

    // Calldata offsets beyond the 4-byte selector are recovered.
    assert!(analysis.symbolic.calldata_offsets.contains(&4));
    assert!(analysis.symbolic.calldata_offsets.contains(&36));

    // Emitted skeleton mentions every selector and event topic.
    let skeleton = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    for selector in &selectors {
        assert!(
            skeleton.contains(selector),
            "skeleton missing selector {selector}"
        );
    }
    assert!(skeleton.contains(&transfer_topic));
    assert!(skeleton.contains(&approval_topic));
    assert!(skeleton.contains("compiler=solc version=0.8.26"));
}

#[test]
fn ownable_pausable_global_guard_and_storage_slot_zero() {
    let bytecode = build_ownable_pausable();
    let (analysis, _, _) = analyze_bytecode(&bytecode);

    assert_eq!(analysis.dispatch.functions.len(), 3);
    let owner_sel = selector_hex("owner()");
    let paused_sel = selector_hex("paused()");
    let transfer_sel = selector_hex("transferOwnership(address)");
    assert_eq!(owner_sel, "0x8da5cb5b");
    assert_eq!(paused_sel, "0x5c975abb");
    assert_eq!(transfer_sel, "0xf2fde38b");

    for sel in [&owner_sel, &paused_sel, &transfer_sel] {
        let func = find_function(&analysis, sel);
        assert!(
            func.has_nonpayable_guard,
            "global CALLVALUE guard should cover {sel}"
        );
    }
    assert_eq!(
        find_function(&analysis, &owner_sel).mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, &paused_sel).mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, &transfer_sel).mutability,
        Mutability::Nonpayable
    );

    // Slot 0 is read by owner()/owner check and written by transferOwnership.
    let slot0 = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x0")
        .expect("slot 0 recovered");
    assert!(!slot0.is_mapping);
    assert_eq!(slot0.access, evm_re::ir::StorageAccessKind::ReadWrite);
    let slot1 = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x1")
        .expect("paused slot 1 recovered");
    assert_eq!(slot1.access, evm_re::ir::StorageAccessKind::Read);

    let event_topic = keccak256_hex(b"OwnershipTransferred(address,address)");
    assert_eq!(
        event_topic,
        "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"
    );
    assert_eq!(find_event(&analysis, &event_topic).log_arity, 3);
}

#[test]
fn vyper_memory_dispatcher_and_metadata_with_immutable_trailer() {
    let bytecode = build_vyper_contract();
    let (analysis, _, _) = analyze_bytecode(&bytecode);

    let metadata = analysis.metadata.as_ref().expect("vyper metadata parsed");
    assert_eq!(metadata.compiler.as_deref(), Some("vyper"));
    assert_eq!(metadata.compiler_version.as_deref(), Some("0.3.10"));
    assert!(metadata.keys.iter().any(|k| k == "vyper"));
    // Tail length includes CBOR payload, 2-byte length, and the 32-byte immutable trailer.
    assert_eq!(metadata.tail_len, 12 + 2 + 32);
    assert_eq!(analysis.exec_len + metadata.tail_len, analysis.raw_len);
    assert_eq!(analysis.raw_len, bytecode.len());

    let set_value_selector = selector_hex("setValue(uint256)");
    let expected = [
        "0x18160ddd", // totalSupply()
        set_value_selector.as_str(),
        "0xd0e30db0", // deposit()
    ];
    // Sort expected the same way the analysis sorts selector entries.
    let mut sorted_expected = expected.to_vec();
    sorted_expected.sort_unstable();
    let recovered: Vec<&str> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    assert_eq!(recovered, sorted_expected);

    assert_eq!(
        find_function(&analysis, "0x18160ddd").mutability,
        Mutability::View
    );
    let set_value = find_function(&analysis, &selector_hex("setValue(uint256)"));
    assert_eq!(set_value.mutability, Mutability::Nonpayable);
    assert_eq!(
        find_function(&analysis, "0xd0e30db0").mutability,
        Mutability::Payable
    );
}

#[test]
fn proxy_family_end_to_end_matrix() {
    // EIP-1167 minimal clone (exact 45-byte runtime).
    let target = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x10, 0x20, 0x30, 0x40, 0x50,
    ];
    let mut clone = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    clone.extend_from_slice(&target);
    clone.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    assert_eq!(clone.len(), 45);
    let (analysis, _, _) = analyze_bytecode(&clone);
    assert_eq!(analysis.raw_len, 45);
    assert_eq!(
        analysis.proxy.kind,
        evm_re::proxy::ProxyKind::Eip1167MinimalProxy
    );
    assert_eq!(
        analysis.proxy.static_target.as_deref(),
        Some("0x112233445566778899aabbccddeeff1020304050")
    );
    assert!(analysis.proxy.has_delegatecall);
    assert!(analysis.proxy.slots_to_probe.is_empty());

    // EIP-7702 delegation designator (0xef0100 || 20-byte target).
    let delegation_target = [
        0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
        0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];
    let mut delegation = vec![0xef, 0x01, 0x00];
    delegation.extend_from_slice(&delegation_target);
    assert_eq!(delegation.len(), 23);
    let (analysis, _, _) = analyze_bytecode(&delegation);
    assert_eq!(analysis.raw_len, 23);
    assert_eq!(
        analysis.proxy.kind,
        evm_re::proxy::ProxyKind::Eip7702Delegation
    );
    assert_eq!(
        analysis.proxy.static_target.as_deref(),
        Some("0xdeadbeef00112233445566778899aabbccddeeff")
    );
    assert!(!analysis.proxy.has_delegatecall);
    assert!(analysis.proxy.slots_to_probe.is_empty());

    // EIP-1967 implementation proxy.
    let eip1967 = build_delegatecall_proxy(EIP1967_IMPL_SLOT);
    let (analysis, _, _) = analyze_bytecode(&eip1967);
    assert_eq!(
        analysis.proxy.kind,
        evm_re::proxy::ProxyKind::Eip1967TransparentOrUups
    );
    assert_eq!(
        analysis.proxy.slots_to_probe,
        vec![format!("0x{EIP1967_IMPL_SLOT}")]
    );
    assert!(analysis.proxy.static_target.is_none());
    assert!(analysis.proxy.has_delegatecall);

    // EIP-1822 UUPS proxy.
    let eip1822 = build_delegatecall_proxy(EIP1822_PROXIABLE_SLOT);
    let (analysis, _, _) = analyze_bytecode(&eip1822);
    assert_eq!(analysis.proxy.kind, evm_re::proxy::ProxyKind::Eip1822Uups);
    assert_eq!(
        analysis.proxy.slots_to_probe,
        vec![format!("0x{EIP1822_PROXIABLE_SLOT}")]
    );
    assert!(analysis.proxy.static_target.is_none());
    assert!(analysis.proxy.has_delegatecall);

    // Diamond / multi-facet proxy with facets() and facetAddress(bytes4) selectors.
    let diamond = build_diamond_proxy();
    let (analysis, _, _) = analyze_bytecode(&diamond);
    assert_eq!(
        analysis.proxy.kind,
        evm_re::proxy::ProxyKind::Eip2535Diamond
    );
    assert!(analysis.proxy.static_target.is_none());
    assert!(analysis.proxy.has_delegatecall);
    assert!(analysis.proxy.slots_to_probe.is_empty());
    assert!(
        analysis
            .dispatch
            .functions
            .iter()
            .any(|f| f.selector == "0x7a0ed627")
    );
    assert!(
        analysis
            .dispatch
            .functions
            .iter()
            .any(|f| f.selector == selector_hex("facetAddress(bytes4)"))
    );
}

#[test]
fn non_dispatcher_fallback_and_receive_only_contracts() {
    let vault = build_receive_vault();
    let (analysis, _, _) = analyze_bytecode(&vault);
    assert!(analysis.dispatch.functions.is_empty());
    assert!(analysis.dispatch.events.is_empty());
    assert!(analysis.dispatch.has_fallback_or_receive);
    let skeleton = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    assert!(skeleton.contains("fallback() external payable { /* detected */ }"));
    assert!(!skeleton.contains("function unresolved_"));
    assert!(!skeleton.contains("event UnknownEvent_"));
    assert!(skeleton.contains("contract Contract_"));

    let forwarder = build_pure_fallback_forwarder();
    let (analysis, _, _) = analyze_bytecode(&forwarder);
    assert!(analysis.dispatch.functions.is_empty());
    assert!(analysis.dispatch.events.is_empty());
    assert!(analysis.dispatch.has_fallback_or_receive);
    assert_eq!(analysis.symbolic.external_call_count, 0);
    assert_eq!(analysis.symbolic.storage_slots.len(), 0);
    let skeleton = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    assert!(skeleton.contains("fallback() external payable { /* detected */ }"));
    assert!(!skeleton.contains("function unresolved_"));
    assert!(!skeleton.contains("event UnknownEvent_"));
}

#[test]
fn signature_enriched_solidity_skeleton() {
    let bytecode = build_erc20();
    let (analysis, _, _) = analyze_bytecode(&bytecode);

    let signatures = [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "approve(address,uint256)",
        "deposit()",
        "add(uint256,uint256)",
    ];
    let mut fn_names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for signature in signatures {
        fn_names.insert(selector_hex(signature), vec![signature.to_string()]);
    }
    let events = [
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
    ];
    let mut ev_names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for signature in events {
        ev_names.insert(
            keccak256_hex(signature.as_bytes()),
            vec![signature.to_string()],
        );
    }

    let emitted = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(emitted.contains("function totalSupply() external view"));
    assert!(emitted.contains("function balanceOf(address) external view"));
    assert!(emitted.contains("function transfer(address,uint256) external"));
    assert!(emitted.contains("function approve(address,uint256) external"));
    assert!(emitted.contains("function deposit() external payable"));
    assert!(emitted.contains("function add(uint256,uint256) external pure"));
    assert!(emitted.contains("event Transfer(address indexed,address indexed,uint256);"));
    assert!(emitted.contains("event Approval(address indexed,address indexed,uint256);"));
    assert!(!emitted.contains("unresolved_"));
    assert!(!emitted.contains("UnknownEvent_"));
}

#[test]
fn erc721_erc165_end_to_end_matrix() {
    let bytecode = build_erc721();
    let (analysis, _, _) = analyze_bytecode(&bytecode);

    let metadata = analysis.metadata.as_ref().expect("solc metadata parsed");
    assert_eq!(metadata.compiler.as_deref(), Some("solc"));
    assert_eq!(metadata.compiler_version.as_deref(), Some("0.8.26"));

    assert_eq!(selector_hex("supportsInterface(bytes4)"), "0x01ffc9a7");
    assert_eq!(selector_hex("ownerOf(uint256)"), "0x6352211e");
    assert_eq!(
        selector_hex("transferFrom(address,address,uint256)"),
        "0x23b872dd"
    );
    assert_eq!(
        selector_hex("setApprovalForAll(address,bool)"),
        "0xa22cb465"
    );

    assert_eq!(analysis.dispatch.functions.len(), 4);
    let selectors: Vec<&str> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    assert_eq!(
        selectors,
        vec![
            "0x01ffc9a7", // supportsInterface(bytes4)
            "0x23b872dd", // transferFrom(address,address,uint256)
            "0x6352211e", // ownerOf(uint256)
            "0xa22cb465", // setApprovalForAll(address,bool)
        ]
    );

    assert_eq!(
        find_function(&analysis, "0x01ffc9a7").mutability,
        Mutability::Pure
    );
    assert_eq!(
        find_function(&analysis, "0x6352211e").mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, "0x23b872dd").mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        find_function(&analysis, "0xa22cb465").mutability,
        Mutability::Nonpayable
    );

    // ERC-721 Transfer has three indexed params -> LOG4; ApprovalForAll -> LOG3.
    let transfer_topic = keccak256_hex(b"Transfer(address,address,uint256)");
    let approval_for_all_topic = keccak256_hex(b"ApprovalForAll(address,address,bool)");
    assert_eq!(
        transfer_topic,
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
    assert_eq!(
        approval_for_all_topic,
        "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"
    );
    assert_eq!(analysis.dispatch.events.len(), 2);
    assert_eq!(find_event(&analysis, &transfer_topic).log_arity, 4);
    assert_eq!(find_event(&analysis, &approval_for_all_topic).log_arity, 3);

    // Owners mapping (slot 2) is read by ownerOf and written by transferFrom;
    // operator approvals mapping (slot 3) is written by setApprovalForAll.
    assert_eq!(analysis.symbolic.storage_slots.len(), 2);
    let owners_slot = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x2")
        .expect("owner mapping slot 2");
    assert!(owners_slot.is_mapping);
    assert_eq!(owners_slot.access, evm_re::ir::StorageAccessKind::ReadWrite);
    let operator_slot = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x3")
        .expect("operator approvals mapping slot 3");
    assert!(operator_slot.is_mapping);
    assert_eq!(operator_slot.access, evm_re::ir::StorageAccessKind::Write);

    assert!(analysis.symbolic.calldata_offsets.contains(&4));
    assert!(analysis.symbolic.calldata_offsets.contains(&68));
    assert!(!analysis.dispatch.has_fallback_or_receive);

    let skeleton = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    for selector in &selectors {
        assert!(
            skeleton.contains(selector),
            "skeleton missing selector {selector}"
        );
    }
    assert!(skeleton.contains(&transfer_topic));
    assert!(skeleton.contains(&approval_for_all_topic));
    assert!(skeleton.contains("mapping_slot_2; // slot=0x2 access=read+write"));
    assert!(skeleton.contains("mapping_slot_3; // slot=0x3 access=write"));
    assert!(skeleton.contains("compiler=solc version=0.8.26"));
}

#[test]
fn erc4626_vault_end_to_end_matrix() {
    let bytecode = build_erc4626_vault();
    let (analysis, _, _) = analyze_bytecode(&bytecode);

    let metadata = analysis.metadata.as_ref().expect("solc metadata parsed");
    assert_eq!(metadata.compiler.as_deref(), Some("solc"));
    assert_eq!(metadata.compiler_version.as_deref(), Some("0.8.26"));

    assert_eq!(selector_hex("asset()"), "0x38d52e0f");
    assert_eq!(selector_hex("totalAssets()"), "0x01e1d114");
    assert_eq!(selector_hex("deposit(uint256,address)"), "0x6e553f65");
    assert_eq!(
        selector_hex("withdraw(uint256,address,address)"),
        "0xb460af94"
    );

    assert_eq!(analysis.dispatch.functions.len(), 4);
    let selectors: Vec<&str> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    assert_eq!(
        selectors,
        vec![
            "0x01e1d114", // totalAssets()
            "0x38d52e0f", // asset()
            "0x6e553f65", // deposit(uint256,address)
            "0xb460af94", // withdraw(uint256,address,address)
        ]
    );

    assert_eq!(
        find_function(&analysis, "0x38d52e0f").mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, "0x01e1d114").mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, "0x6e553f65").mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        find_function(&analysis, "0xb460af94").mutability,
        Mutability::Nonpayable
    );

    let deposit_topic = keccak256_hex(b"Deposit(address,address,uint256,uint256)");
    let withdraw_topic = keccak256_hex(b"Withdraw(address,address,address,uint256,uint256)");
    assert_eq!(
        deposit_topic,
        "0xdcbc1c05240f31ff3ad067ef1ee35ce4997762752e3a095284754544f4c709d7"
    );
    assert_eq!(
        withdraw_topic,
        "0xfbde797d201c681b91056529119e0b02407c7bb96a4a2c75c01fc9667232c8db"
    );
    assert_eq!(analysis.dispatch.events.len(), 2);
    assert_eq!(find_event(&analysis, &deposit_topic).log_arity, 3);
    assert_eq!(find_event(&analysis, &withdraw_topic).log_arity, 4);

    // asset() slot 0 read, totalAssets() slot 1 read/write (deposit updates it),
    // and share balances mapping slot 2 read/write across deposit/withdraw.
    assert_eq!(analysis.symbolic.storage_slots.len(), 3);
    let asset_slot = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x0")
        .expect("asset slot 0");
    assert!(!asset_slot.is_mapping);
    assert_eq!(asset_slot.access, evm_re::ir::StorageAccessKind::Read);
    let total_assets_slot = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x1")
        .expect("totalAssets slot 1");
    assert!(!total_assets_slot.is_mapping);
    assert_eq!(
        total_assets_slot.access,
        evm_re::ir::StorageAccessKind::ReadWrite
    );
    let shares_slot = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x2")
        .expect("shares mapping slot 2");
    assert!(shares_slot.is_mapping);
    assert_eq!(shares_slot.access, evm_re::ir::StorageAccessKind::ReadWrite);

    for offset in [4u64, 36, 68] {
        assert!(
            analysis.symbolic.calldata_offsets.contains(&offset),
            "missing calldata offset {offset}"
        );
    }
    assert!(!analysis.dispatch.has_fallback_or_receive);

    let skeleton = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    for selector in &selectors {
        assert!(
            skeleton.contains(selector),
            "skeleton missing selector {selector}"
        );
    }
    assert!(skeleton.contains(&deposit_topic));
    assert!(skeleton.contains(&withdraw_topic));
    assert!(skeleton.contains("slot_0; // slot=0x0 access=read"));
    assert!(skeleton.contains("slot_1; // slot=0x1 access=read+write"));
    assert!(skeleton.contains("mapping_slot_2; // slot=0x2 access=read+write"));
    assert!(skeleton.contains("compiler=solc version=0.8.26"));
}

#[test]
fn via_ir_binary_dispatch_and_shared_callvalue_helper() {
    let bytecode = build_via_ir_binary_dispatch();
    let (analysis, _, _) = analyze_bytecode(&bytecode);

    assert_eq!(analysis.dispatch.functions.len(), 4);
    let selectors: Vec<&str> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    assert_eq!(
        selectors,
        vec![
            "0x095ea7b3", // approve(address,uint256)
            "0x18160ddd", // totalSupply()
            "0x70a08231", // balanceOf(address)
            "0xa9059cbb", // transfer(address,uint256)
        ]
    );

    // Every entrypoint reaches the shared CALLVALUE helper; its dynamic return JUMP is
    // resolved by RC-CFA, so no function retains an unresolved dynamic jump.
    for func in &analysis.dispatch.functions {
        assert!(
            func.has_nonpayable_guard,
            "shared CALLVALUE helper guard missing for {}",
            func.selector
        );
        assert!(
            !func.has_dynamic_jumps,
            "RC-CFA should resolve shared helper return for {}",
            func.selector
        );
    }
    assert!(
        analysis.dispatch.resolved_dynamic_jump_blocks >= 1,
        "RC-CFA should record resolved shared-helper return jump"
    );
    assert!(analysis.dispatch.cfa_states_explored > 0);

    assert_eq!(
        find_function(&analysis, "0x18160ddd").mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, "0x70a08231").mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, "0xa9059cbb").mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        find_function(&analysis, "0x095ea7b3").mutability,
        Mutability::Nonpayable
    );

    let transfer_topic = keccak256_hex(b"Transfer(address,address,uint256)");
    let approval_topic = keccak256_hex(b"Approval(address,address,uint256)");
    assert_eq!(analysis.dispatch.events.len(), 2);
    assert_eq!(find_event(&analysis, &transfer_topic).log_arity, 3);
    assert_eq!(find_event(&analysis, &approval_topic).log_arity, 3);

    assert_eq!(analysis.symbolic.storage_slots.len(), 3);
    let slot0 = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x0")
        .expect("totalSupply slot 0");
    assert!(!slot0.is_mapping);
    assert_eq!(slot0.access, evm_re::ir::StorageAccessKind::Read);
    let balances = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x2")
        .expect("balances mapping slot 2");
    assert!(balances.is_mapping);
    assert_eq!(balances.access, evm_re::ir::StorageAccessKind::ReadWrite);
    let allowances = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x3")
        .expect("allowances mapping slot 3");
    assert!(allowances.is_mapping);
    assert_eq!(allowances.access, evm_re::ir::StorageAccessKind::Write);

    let skeleton = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    for selector in &selectors {
        assert!(
            skeleton.contains(selector),
            "skeleton missing selector {selector}"
        );
    }
    assert!(skeleton.contains(&transfer_topic));
    assert!(skeleton.contains(&approval_topic));
    assert!(skeleton.contains("slot_0; // slot=0x0 access=read"));
    assert!(skeleton.contains("mapping_slot_2; // slot=0x2 access=read+write"));
    assert!(skeleton.contains("mapping_slot_3; // slot=0x3 access=write"));
}

#[test]
fn mined_zero_selector_and_xor_sub_dispatch_idioms() {
    let bytecode = build_mined_zero_xor_sub_dispatch();
    let (analysis, _, _) = analyze_bytecode(&bytecode);

    assert_eq!(analysis.dispatch.functions.len(), 4);
    let selectors: Vec<&str> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    assert_eq!(
        selectors,
        vec![
            "0x00000000", // mined zero selector
            "0x095ea7b3", // approve(address,uint256) via non-inverted SUB
            "0x18160ddd", // totalSupply() via XOR + ISZERO
            "0x70a08231", // balanceOf(address) via SUB + ISZERO
        ]
    );

    assert_eq!(
        find_function(&analysis, "0x00000000").mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        find_function(&analysis, "0x095ea7b3").mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        find_function(&analysis, "0x18160ddd").mutability,
        Mutability::View
    );
    assert_eq!(
        find_function(&analysis, "0x70a08231").mutability,
        Mutability::View
    );

    let transfer_topic = keccak256_hex(b"Transfer(address,address,uint256)");
    let approval_topic = keccak256_hex(b"Approval(address,address,uint256)");
    assert_eq!(analysis.dispatch.events.len(), 2);
    assert_eq!(find_event(&analysis, &transfer_topic).log_arity, 3);
    assert_eq!(find_event(&analysis, &approval_topic).log_arity, 3);

    // Mined zero-selector claim writes slot 0; totalSupply reads it. balanceOf reads mapping
    // slot 2; approve writes mapping slot 3.
    assert_eq!(analysis.symbolic.storage_slots.len(), 3);
    let slot0 = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x0")
        .expect("claim/totalSupply slot 0");
    assert!(!slot0.is_mapping);
    assert_eq!(slot0.access, evm_re::ir::StorageAccessKind::ReadWrite);
    let balances = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x2")
        .expect("balances mapping slot 2");
    assert!(balances.is_mapping);
    assert_eq!(balances.access, evm_re::ir::StorageAccessKind::Read);
    let allowances = analysis
        .symbolic
        .storage_slots
        .iter()
        .find(|s| s.slot == "0x3")
        .expect("allowances mapping slot 3");
    assert!(allowances.is_mapping);
    assert_eq!(allowances.access, evm_re::ir::StorageAccessKind::Write);

    assert!(analysis.symbolic.calldata_offsets.contains(&4));
    assert!(!analysis.dispatch.has_fallback_or_receive);

    let skeleton = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    for selector in &selectors {
        assert!(
            skeleton.contains(selector),
            "skeleton missing selector {selector}"
        );
    }
    assert!(skeleton.contains(&transfer_topic));
    assert!(skeleton.contains(&approval_topic));
    assert!(skeleton.contains("slot_0; // slot=0x0 access=read+write"));
    assert!(skeleton.contains("mapping_slot_2; // slot=0x2 access=read"));
    assert!(skeleton.contains("mapping_slot_3; // slot=0x3 access=write"));
}
