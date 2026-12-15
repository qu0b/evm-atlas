//! Stage-3 research prototype: deterministic Ethereum/DeFi archetype classifier.
//!
//! This file is intentionally self-contained (only existing `evm-re` public APIs and no new
//! dependencies) so it can be promoted into a Wave-2/3 indexing pass without touching shared
//! source files. Every expected selector and event topic0 is computed with `keccak256_hex` from
//! canonical ABI signatures instead of hard-coded hashes.

use evm_re::disasm::Instruction;
use evm_re::proxy::ProxyKind;
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode, keccak256_hex};
use std::collections::{BTreeMap, BTreeSet};

/// A single archetype match with exact match counters and a confidence score in basis points.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArchetypeMatch {
    name: &'static str,
    matched_required: usize,
    total_required: usize,
    matched_events: usize,
    confidence_bps: u16,
    missing_required: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchetypeSignal {
    None,
    Proxy,
    Factory,
}

struct ArchetypeSpec {
    name: &'static str,
    required_selectors: &'static [&'static str],
    optional_selectors: &'static [&'static str],
    expected_events: &'static [&'static str],
    signal: ArchetypeSignal,
}

fn selector_of(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

fn topic0_of(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())
}

const ARCHETYPE_SPECS: &[ArchetypeSpec] = &[
    ArchetypeSpec {
        name: "Erc20",
        required_selectors: &[
            "totalSupply()",
            "balanceOf(address)",
            "transfer(address,uint256)",
            "allowance(address,address)",
            "approve(address,uint256)",
            "transferFrom(address,address,uint256)",
        ],
        optional_selectors: &[
            "name()",
            "symbol()",
            "decimals()",
            "increaseAllowance(address,uint256)",
            "decreaseAllowance(address,uint256)",
        ],
        expected_events: &[
            "Transfer(address,address,uint256)",
            "Approval(address,address,uint256)",
        ],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Erc2612Permit",
        required_selectors: &[
            "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            "nonces(address)",
            "DOMAIN_SEPARATOR()",
        ],
        optional_selectors: &["eip712Domain()"],
        expected_events: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Erc721",
        required_selectors: &[
            "balanceOf(address)",
            "ownerOf(uint256)",
            "safeTransferFrom(address,address,uint256)",
            "transferFrom(address,address,uint256)",
            "approve(address,uint256)",
            "setApprovalForAll(address,bool)",
            "getApproved(uint256)",
            "isApprovedForAll(address,address)",
        ],
        optional_selectors: &[
            "safeTransferFrom(address,address,uint256,bytes)",
            "name()",
            "symbol()",
            "tokenURI(uint256)",
            "supportsInterface(bytes4)",
        ],
        expected_events: &[
            "Transfer(address,address,uint256)",
            "Approval(address,address,uint256)",
            "ApprovalForAll(address,address,bool)",
        ],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Erc1155",
        required_selectors: &[
            "balanceOf(address,uint256)",
            "balanceOfBatch(address[],uint256[])",
            "setApprovalForAll(address,bool)",
            "isApprovedForAll(address,address)",
            "safeTransferFrom(address,address,uint256,uint256,bytes)",
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
        ],
        optional_selectors: &["uri(uint256)", "supportsInterface(bytes4)"],
        expected_events: &[
            "TransferSingle(address,address,address,uint256,uint256)",
            "TransferBatch(address,address,address,uint256[],uint256[])",
        ],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Erc4626Vault",
        required_selectors: &[
            "asset()",
            "totalAssets()",
            "convertToShares(uint256)",
            "convertToAssets(uint256)",
            "deposit(uint256,address)",
            "mint(uint256,address)",
            "withdraw(uint256,address,address)",
            "redeem(uint256,address,address)",
        ],
        optional_selectors: &[
            "maxDeposit(address)",
            "previewDeposit(uint256)",
            "maxMint(address)",
            "previewMint(uint256)",
            "maxWithdraw(address)",
            "previewWithdraw(uint256)",
            "maxRedeem(address)",
            "previewRedeem(uint256)",
        ],
        expected_events: &[
            "Deposit(address,address,uint256,uint256)",
            "Withdraw(address,address,address,uint256,uint256)",
        ],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Ownable",
        required_selectors: &[
            "owner()",
            "transferOwnership(address)",
            "renounceOwnership()",
        ],
        optional_selectors: &["pendingOwner()", "acceptOwnership()"],
        expected_events: &["OwnershipTransferred(address,address)"],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "AccessControl",
        required_selectors: &[
            "hasRole(bytes32,address)",
            "getRoleAdmin(bytes32)",
            "grantRole(bytes32,address)",
            "revokeRole(bytes32,address)",
            "renounceRole(bytes32,address)",
        ],
        optional_selectors: &["supportsInterface(bytes4)"],
        expected_events: &[
            "RoleGranted(bytes32,address,address)",
            "RoleRevoked(bytes32,address,address)",
        ],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "UniswapV2Pair",
        required_selectors: &[
            "getReserves()",
            "token0()",
            "token1()",
            "swap(uint256,uint256,address,bytes)",
            "mint(address)",
            "burn(address)",
            "sync()",
        ],
        optional_selectors: &[
            "factory()",
            "kLast()",
            "price0CumulativeLast()",
            "price1CumulativeLast()",
        ],
        expected_events: &[
            "Swap(address,uint256,uint256,uint256,uint256,address)",
            "Sync(uint112,uint112)",
        ],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Proxy",
        required_selectors: &[],
        optional_selectors: &[],
        expected_events: &[],
        signal: ArchetypeSignal::Proxy,
    },
    ArchetypeSpec {
        name: "Factory",
        required_selectors: &[],
        optional_selectors: &[],
        expected_events: &[],
        signal: ArchetypeSignal::Factory,
    },
];

fn compute_confidence(
    spec: &ArchetypeSpec,
    matched_required: usize,
    matched_optional: usize,
    matched_events: usize,
    has_create: bool,
    has_create2: bool,
    has_embedded_child_metadata: bool,
) -> u16 {
    if spec.required_selectors.is_empty() {
        return match spec.signal {
            ArchetypeSignal::Proxy => 10_000,
            ArchetypeSignal::Factory => {
                let mut score = 8_000u32;
                if has_create {
                    score += 1_000;
                }
                if has_create2 {
                    score += 1_000;
                }
                if has_embedded_child_metadata {
                    score += 500;
                }
                score.min(10_000) as u16
            }
            ArchetypeSignal::None => 0,
        };
    }

    let total_required = spec.required_selectors.len();
    let total_events = spec.expected_events.len();
    let total_optional = spec.optional_selectors.len();

    // 80% weight on required selectors and 20% on expected events. Optional selectors can only
    // add a small bonus when required/event coverage is incomplete, so complete required+event
    // coverage is always exactly 10_000 bps regardless of optional extensions.
    let mut score = 8_000u32 * matched_required as u32 / total_required as u32;
    if total_events > 0 {
        score += 2_000u32 * matched_events as u32 / total_events as u32;
    } else {
        score += 2_000;
    }
    if total_optional > 0 && score < 10_000 {
        score += 400u32 * matched_optional as u32 / total_optional as u32;
    }
    score.min(10_000) as u16
}

/// Classify a Stage 1+2 analysis into deterministically sorted archetype matches.
///
/// Selector-based archetypes are emitted as soon as at least one required selector matches (so
/// partial contracts keep exact `missing_required` diagnostics). Signal-based archetypes (`Proxy`,
/// `Factory`) are emitted only when their bytecode/proxy signal is present. Results are sorted by
/// descending `confidence_bps`, then ascending `name` for stable tie-breaking.
fn classify_archetypes(analysis: &ContractAnalysis, insns: &[Instruction]) -> Vec<ArchetypeMatch> {
    let present_selectors: BTreeSet<&str> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    let present_topics: BTreeSet<&str> = analysis
        .dispatch
        .events
        .iter()
        .map(|e| e.topic0.as_str())
        .collect();

    let has_create = insns.iter().any(|i| i.opcode.byte == 0xf0);
    let has_create2 = insns.iter().any(|i| i.opcode.byte == 0xf5);
    let proxy_detected = analysis.proxy.kind != ProxyKind::None;
    let has_embedded_child_metadata = analysis
        .metadata
        .as_ref()
        .is_some_and(|m| !m.keys.is_empty());

    let mut matches = Vec::new();
    for spec in ARCHETYPE_SPECS {
        let mut matched_required = 0usize;
        let mut matched_optional = 0usize;
        let mut matched_events = 0usize;
        let mut missing_required = Vec::new();

        for &signature in spec.required_selectors {
            let selector = selector_of(signature);
            if present_selectors.contains(selector.as_str()) {
                matched_required += 1;
            } else {
                missing_required.push(selector);
            }
        }
        for &signature in spec.optional_selectors {
            if present_selectors.contains(selector_of(signature).as_str()) {
                matched_optional += 1;
            }
        }
        for &signature in spec.expected_events {
            if present_topics.contains(topic0_of(signature).as_str()) {
                matched_events += 1;
            }
        }

        let emitted = match spec.signal {
            ArchetypeSignal::None => matched_required > 0,
            ArchetypeSignal::Proxy => proxy_detected,
            ArchetypeSignal::Factory => has_create || has_create2,
        };
        if !emitted {
            continue;
        }

        let confidence_bps = compute_confidence(
            spec,
            matched_required,
            matched_optional,
            matched_events,
            has_create,
            has_create2,
            has_embedded_child_metadata,
        );
        matches.push(ArchetypeMatch {
            name: spec.name,
            matched_required,
            total_required: spec.required_selectors.len(),
            matched_events,
            confidence_bps,
            missing_required,
        });
    }

    matches.sort_by(|a, b| {
        b.confidence_bps
            .cmp(&a.confidence_bps)
            .then_with(|| a.name.cmp(b.name))
    });
    matches
}

// ---------------------------------------------------------------------------
// Deterministic test-bytecode assembler (only public byte-level primitives).
// ---------------------------------------------------------------------------

enum AsmItem {
    Bytes(Vec<u8>),
    Label(String),
    Push2(String),
}

struct Asm {
    items: Vec<AsmItem>,
}

impl Asm {
    fn new() -> Self {
        Self { items: Vec::new() }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.items.push(AsmItem::Bytes(bytes.to_vec()));
    }

    fn label(&mut self, name: &str) {
        self.items.push(AsmItem::Label(name.to_string()));
    }

    fn push2_label(&mut self, label: &str) {
        self.items.push(AsmItem::Push2(label.to_string()));
    }

    fn build(&self) -> Vec<u8> {
        let mut labels = BTreeMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                AsmItem::Bytes(bytes) => pc += bytes.len(),
                AsmItem::Label(name) => {
                    labels.insert(name.clone(), pc);
                }
                AsmItem::Push2(_) => pc += 3,
            }
        }

        let mut out = Vec::with_capacity(pc);
        for item in &self.items {
            match item {
                AsmItem::Bytes(bytes) => out.extend_from_slice(bytes),
                AsmItem::Label(_) => {}
                AsmItem::Push2(name) => {
                    let target = *labels.get(name).expect("unknown label");
                    assert!(target <= u16::MAX as usize, "label out of PUSH2 range");
                    out.push(0x61);
                    out.extend_from_slice(&(target as u16).to_be_bytes());
                }
            }
        }
        out
    }
}

fn hex_bytes(hex_str: &str) -> Vec<u8> {
    decode_hex_bytecode(hex_str).expect("valid hex input")
}

fn append_events(asm: &mut Asm, events: &[&str]) {
    for &event in events {
        let mut push32 = vec![0x7f];
        push32.extend(hex_bytes(&topic0_of(event)));
        asm.bytes(&push32);
        // PUSH0 PUSH0 LOG1: static topic0 is found by the event extractor.
        asm.bytes(&[0x5f, 0x5f, 0xa1]);
    }
}

/// Assemble a Solidity-style selector dispatcher plus a shared body that contains optional extra
/// opcodes and LOG1 emissions for the supplied event signatures.
fn build_contract(selectors: &[&str], events: &[&str], extra_code: &[u8]) -> Vec<u8> {
    let unique_selectors: BTreeSet<String> = selectors.iter().map(|sig| selector_of(sig)).collect();

    let mut asm = Asm::new();
    // CALLDATASIZE PUSH1 0x04 LT PUSH2 reject JUMPI
    asm.bytes(&[0x36, 0x60, 0x04, 0x10]);
    asm.push2_label("reject");
    asm.bytes(&[0x57]);
    // PUSH0 CALLDATALOAD PUSH1 0xe0 SHR
    asm.bytes(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);

    for selector in &unique_selectors {
        let mut push4 = vec![0x63];
        push4.extend(hex_bytes(selector));
        asm.bytes(&[0x80]); // DUP1
        asm.bytes(&push4);
        asm.bytes(&[0x14]); // EQ
        asm.push2_label("body");
        asm.bytes(&[0x57]); // JUMPI
    }

    asm.push2_label("reject");
    asm.bytes(&[0x56]); // JUMP

    asm.label("reject");
    asm.bytes(&[0x5b, 0x5f, 0x5f, 0xfd]); // JUMPDEST PUSH0 PUSH0 REVERT

    asm.label("body");
    asm.bytes(&[0x5b]); // JUMPDEST
    asm.bytes(extra_code);
    append_events(&mut asm, events);
    asm.bytes(&[0x00]); // STOP

    asm.build()
}

fn append_solc_metadata(code: &mut Vec<u8>) {
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]);
    cbor.extend_from_slice(&[0x12; 34]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
}

fn classify_code(code: &[u8]) -> (ContractAnalysis, Vec<ArchetypeMatch>) {
    let (analysis, insns, _) = analyze_bytecode(code);
    let matches = classify_archetypes(&analysis, &insns);
    assert_sorted_and_bounded(&matches);
    (analysis, matches)
}

fn assert_sorted_and_bounded(matches: &[ArchetypeMatch]) {
    for pair in matches.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        assert!(
            a.confidence_bps > b.confidence_bps
                || (a.confidence_bps == b.confidence_bps && a.name <= b.name),
            "matches must be sorted by confidence desc then name asc: {a:?} before {b:?}"
        );
    }
    for m in matches {
        assert!(m.confidence_bps <= 10_000, "confidence out of range: {m:?}");
        assert_eq!(
            m.matched_required + m.missing_required.len(),
            m.total_required,
            "required match counters must partition total_required: {m:?}"
        );
    }
}

fn find_match<'a>(matches: &'a [ArchetypeMatch], name: &str) -> Option<&'a ArchetypeMatch> {
    matches.iter().find(|m| m.name == name)
}

#[test]
fn classifies_erc20_ownable_and_permit_multi_label() {
    let selectors = [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "allowance(address,address)",
        "approve(address,uint256)",
        "transferFrom(address,address,uint256)",
        "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
        "nonces(address)",
        "DOMAIN_SEPARATOR()",
        "owner()",
        "transferOwnership(address)",
        "renounceOwnership()",
    ];
    let events = [
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
        "OwnershipTransferred(address,address)",
    ];
    let code = build_contract(&selectors, &events, &[]);
    let (_analysis, matches) = classify_code(&code);

    let names: Vec<&str> = matches.iter().map(|m| m.name).collect();
    assert_eq!(names, vec!["Erc20", "Erc2612Permit", "Ownable", "Erc721"]);

    let erc20 = find_match(&matches, "Erc20").expect("ERC-20 match");
    assert_eq!(erc20.matched_required, 6);
    assert_eq!(erc20.total_required, 6);
    assert_eq!(erc20.matched_events, 2);
    assert_eq!(erc20.confidence_bps, 10_000);
    assert!(erc20.missing_required.is_empty());

    let permit = find_match(&matches, "Erc2612Permit").expect("EIP-2612 match");
    assert_eq!(permit.matched_required, 3);
    assert_eq!(permit.total_required, 3);
    assert_eq!(permit.matched_events, 0);
    assert_eq!(permit.confidence_bps, 10_000);
    assert!(permit.missing_required.is_empty());

    let ownable = find_match(&matches, "Ownable").expect("Ownable match");
    assert_eq!(ownable.matched_required, 3);
    assert_eq!(ownable.total_required, 3);
    assert_eq!(ownable.matched_events, 1);
    assert_eq!(ownable.confidence_bps, 10_000);
    assert!(ownable.missing_required.is_empty());

    // ERC-20 shares balanceOf/transferFrom/approve with ERC-721, but missing ERC-721-only
    // selectors/events should keep it as a lower-confidence partial candidate.
    let erc721_partial = find_match(&matches, "Erc721").expect("partial ERC-721 candidate");
    assert_eq!(erc721_partial.matched_required, 3);
    assert_eq!(erc721_partial.total_required, 8);
    assert_eq!(erc721_partial.matched_events, 2);
    assert!(erc721_partial.confidence_bps < 10_000);
    assert_eq!(erc721_partial.missing_required.len(), 5);
}

#[test]
fn classifies_erc721_with_exact_required_and_events() {
    let selectors = [
        "balanceOf(address)",
        "ownerOf(uint256)",
        "safeTransferFrom(address,address,uint256)",
        "transferFrom(address,address,uint256)",
        "approve(address,uint256)",
        "setApprovalForAll(address,bool)",
        "getApproved(uint256)",
        "isApprovedForAll(address,address)",
    ];
    let events = [
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
        "ApprovalForAll(address,address,bool)",
    ];
    let code = build_contract(&selectors, &events, &[]);
    let (_analysis, matches) = classify_code(&code);

    let erc721 = find_match(&matches, "Erc721").expect("ERC-721 match");
    assert_eq!(erc721.matched_required, 8);
    assert_eq!(erc721.total_required, 8);
    assert_eq!(erc721.matched_events, 3);
    assert_eq!(erc721.confidence_bps, 10_000);
    assert!(erc721.missing_required.is_empty());

    let erc20_partial = find_match(&matches, "Erc20").expect("shared ERC-20 selectors");
    assert!(erc20_partial.confidence_bps < 10_000);
}

#[test]
fn classifies_erc4626_vault() {
    let selectors = [
        "asset()",
        "totalAssets()",
        "convertToShares(uint256)",
        "convertToAssets(uint256)",
        "deposit(uint256,address)",
        "mint(uint256,address)",
        "withdraw(uint256,address,address)",
        "redeem(uint256,address,address)",
    ];
    let events = [
        "Deposit(address,address,uint256,uint256)",
        "Withdraw(address,address,address,uint256,uint256)",
    ];
    let code = build_contract(&selectors, &events, &[]);
    let (_analysis, matches) = classify_code(&code);

    let vault = find_match(&matches, "Erc4626Vault").expect("ERC-4626 match");
    assert_eq!(vault.matched_required, 8);
    assert_eq!(vault.total_required, 8);
    assert_eq!(vault.matched_events, 2);
    assert_eq!(vault.confidence_bps, 10_000);
    assert!(vault.missing_required.is_empty());
}

#[test]
fn classifies_uniswap_v2_pair() {
    let selectors = [
        "getReserves()",
        "token0()",
        "token1()",
        "swap(uint256,uint256,address,bytes)",
        "mint(address)",
        "burn(address)",
        "sync()",
    ];
    let events = [
        "Swap(address,uint256,uint256,uint256,uint256,address)",
        "Sync(uint112,uint112)",
    ];
    let code = build_contract(&selectors, &events, &[]);
    let (_analysis, matches) = classify_code(&code);

    let pair = find_match(&matches, "UniswapV2Pair").expect("UniswapV2Pair match");
    assert_eq!(pair.matched_required, 7);
    assert_eq!(pair.total_required, 7);
    assert_eq!(pair.matched_events, 2);
    assert_eq!(pair.confidence_bps, 10_000);
    assert!(pair.missing_required.is_empty());
}

#[test]
fn classifies_access_control() {
    let selectors = [
        "hasRole(bytes32,address)",
        "getRoleAdmin(bytes32)",
        "grantRole(bytes32,address)",
        "revokeRole(bytes32,address)",
        "renounceRole(bytes32,address)",
    ];
    let events = [
        "RoleGranted(bytes32,address,address)",
        "RoleRevoked(bytes32,address,address)",
    ];
    let code = build_contract(&selectors, &events, &[]);
    let (_analysis, matches) = classify_code(&code);

    let access = find_match(&matches, "AccessControl").expect("AccessControl match");
    assert_eq!(access.matched_required, 5);
    assert_eq!(access.total_required, 5);
    assert_eq!(access.matched_events, 2);
    assert_eq!(access.confidence_bps, 10_000);
    assert!(access.missing_required.is_empty());
}

#[test]
fn classifies_eip1167_and_eip1967_proxies() {
    let eip1167 = hex_bytes(
        "0x363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3",
    );
    let (analysis, matches) = classify_code(&eip1167);
    assert_eq!(analysis.proxy.kind, ProxyKind::Eip1167MinimalProxy);
    let proxy = find_match(&matches, "Proxy").expect("EIP-1167 proxy match");
    assert_eq!(proxy.confidence_bps, 10_000);
    assert_eq!(proxy.total_required, 0);
    assert_eq!(matches.len(), 1);

    let mut eip1967 = vec![0x7f];
    eip1967.extend(hex_bytes(
        "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    ));
    // SLOAD and POP around the slot read, followed by DELEGATECALL forwarding.
    eip1967.extend_from_slice(&[0x5f, 0x54, 0x50, 0x5f, 0x5f, 0x5f, 0x5f, 0xf4, 0x00]);
    let (analysis, matches) = classify_code(&eip1967);
    assert_eq!(analysis.proxy.kind, ProxyKind::Eip1967TransparentOrUups);
    let proxy = find_match(&matches, "Proxy").expect("EIP-1967 proxy match");
    assert_eq!(proxy.confidence_bps, 10_000);
    assert_eq!(matches.len(), 1);
}

#[test]
fn classifies_create_and_create2_factories() {
    // PUSH0 PUSH0 PUSH0 PUSH0 CREATE2 STOP (no metadata)
    let create2_only = [0x5f, 0x5f, 0x5f, 0x5f, 0xf5, 0x00];
    let (_analysis, matches) = classify_code(&create2_only);
    assert_eq!(matches.len(), 1);
    let factory = find_match(&matches, "Factory").expect("CREATE2 factory match");
    assert_eq!(factory.confidence_bps, 9_000);

    // CREATE2 with optional embedded compiler metadata signal.
    let mut with_metadata = create2_only.to_vec();
    append_solc_metadata(&mut with_metadata);
    let (analysis, matches) = classify_code(&with_metadata);
    assert!(analysis.metadata.is_some());
    let factory = find_match(&matches, "Factory").expect("CREATE2 factory with metadata");
    assert_eq!(factory.confidence_bps, 9_500);

    // Both CREATE and CREATE2 reach full confidence.
    let both = [0x5f, 0x5f, 0x5f, 0xf0, 0x5f, 0x5f, 0x5f, 0x5f, 0xf5, 0x00];
    let (_analysis, matches) = classify_code(&both);
    let factory = find_match(&matches, "Factory").expect("CREATE + CREATE2 factory");
    assert_eq!(factory.confidence_bps, 10_000);
}

#[test]
fn partial_erc20_reports_low_confidence_and_exact_missing_required() {
    let code = build_contract(
        &[
            "totalSupply()",
            "balanceOf(address)",
            "transfer(address,uint256)",
        ],
        &["Transfer(address,address,uint256)"],
        &[],
    );
    let (_analysis, matches) = classify_code(&code);

    let erc20 = find_match(&matches, "Erc20").expect("partial ERC-20 match");
    assert_eq!(erc20.matched_required, 3);
    assert_eq!(erc20.total_required, 6);
    assert_eq!(erc20.matched_events, 1);
    assert!(erc20.confidence_bps < 10_000);
    assert!(erc20.confidence_bps > 0);
    assert_eq!(
        erc20.missing_required,
        vec![
            selector_of("allowance(address,address)"),
            selector_of("approve(address,uint256)"),
            selector_of("transferFrom(address,address,uint256)"),
        ]
    );
}

#[test]
fn empty_and_malformed_bytecode_are_safe_and_deterministic() {
    let cases = [
        Vec::new(),
        vec![0x7f, 0xde, 0xad],              // truncated PUSH32
        vec![0xfe; 32],                      // invalid opcodes
        hex_bytes("0x600060005260206000f3"), // tiny valid RETURN
    ];
    for code in cases {
        let (_, first) = classify_code(&code);
        let (_, second) = classify_code(&code);
        assert_eq!(first, second);
        assert!(first.is_empty(), "unexpected matches {first:?}");
    }
}

#[test]
fn push_immediates_do_not_trigger_factory_signal() {
    // PUSH32 whose immediate contains CREATE/CREATE2 bytes, followed by STOP.
    let mut push32 = vec![0x7f];
    push32.extend_from_slice(&[0xf0, 0xf5, 0xf4, 0x00]);
    push32.resize(1 + 32, 0x00);
    let mut code = push32;
    code.push(0x00);

    let (analysis, matches) = classify_code(&code);
    assert_eq!(analysis.proxy.kind, ProxyKind::None);
    assert!(matches.is_empty());
}
