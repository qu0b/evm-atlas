//! Stage-3 research prototype: deterministic Ethereum/DeFi archetype classifier.
//!
//! This file is intentionally self-contained (only existing `evm-re` public APIs and no new
//! dependencies) so it can be promoted into a Wave-2/3 indexing pass without touching shared
//! source files. Every expected selector and event topic0 is computed with `keccak256_hex` from
//! canonical ABI signatures instead of hard-coded hashes.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::Instruction;
use evm_re::proxy::ProxyKind;
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode, keccak256_hex};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// EIP-1967 implementation slot: `keccak256("eip1967.proxy.implementation") - 1`.
const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

/// A single archetype match with exact match counters and a confidence score in basis points.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArchetypeMatch {
    name: &'static str,
    matched_required: usize,
    total_required: usize,
    matched_events: usize,
    confidence_bps: u16,
    missing_required: Vec<String>,
    /// Emitted archetypes composed by this match (e.g. `Erc4626Vault` -> `Erc20`).
    composes: Vec<&'static str>,
    /// Coarse hierarchy rank used to order equal-confidence composite matches.
    priority: u8,
}

impl ArchetypeMatch {
    fn confidence(&self) -> f64 {
        f64::from(self.confidence_bps) / 10_000.0
    }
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
    /// At least one of these selectors must be present to emit the archetype. Used to
    /// distinguish archetypes that otherwise share overlapping selectors (ERC-20 vs ERC-721,
    /// ERC-721 vs ERC-1155, etc.). Empty means no extra constraint.
    discriminators: &'static [&'static str],
    /// Higher priority wins confidence ties (e.g. vault primary over ERC-20 secondary).
    priority: u8,
    /// Archetypes that should also be emitted/linked when this archetype matches.
    composes: &'static [&'static str],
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
        // ERC-20 shares balanceOf/approve/transferFrom with ERC-721, so require at least one
        // ERC-20-exclusive signal to avoid classifying a pure ERC-721 as ERC-20.
        discriminators: &[
            "transfer(address,uint256)",
            "allowance(address,address)",
            "decimals()",
        ],
        priority: 0,
        composes: &[],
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
        discriminators: &[],
        priority: 0,
        composes: &[],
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
        // Discriminating ERC-721 selectors (ownerOf/getApproved/safeTransferFrom/tokenURI) are
        // absent from ERC-20 and ERC-1155 (aside from ERC-721/1155 shared approval-for-all).
        discriminators: &[
            "ownerOf(uint256)",
            "safeTransferFrom(address,address,uint256)",
            "safeTransferFrom(address,address,uint256,bytes)",
            "getApproved(uint256)",
            "tokenURI(uint256)",
        ],
        priority: 0,
        composes: &[],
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
        discriminators: &[
            "balanceOf(address,uint256)",
            "balanceOfBatch(address[],uint256[])",
            "safeTransferFrom(address,address,uint256,uint256,bytes)",
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            "uri(uint256)",
        ],
        priority: 0,
        composes: &[],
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
        discriminators: &[
            "asset()",
            "totalAssets()",
            "convertToShares(uint256)",
            "convertToAssets(uint256)",
        ],
        priority: 10,
        composes: &["Erc20"],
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
        discriminators: &[],
        priority: 0,
        composes: &[],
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
        discriminators: &[],
        priority: 0,
        composes: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Weth",
        required_selectors: &["deposit()", "withdraw(uint256)"],
        optional_selectors: &[
            "totalSupply()",
            "balanceOf(address)",
            "transfer(address,uint256)",
            "allowance(address,address)",
            "approve(address,uint256)",
            "transferFrom(address,address,uint256)",
            "name()",
            "symbol()",
            "decimals()",
        ],
        expected_events: &["Deposit(address,uint256)", "Withdrawal(address,uint256)"],
        discriminators: &["deposit()", "withdraw(uint256)"],
        priority: 5,
        composes: &["Erc20"],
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
        discriminators: &[
            "getReserves()",
            "swap(uint256,uint256,address,bytes)",
            "sync()",
        ],
        priority: 0,
        composes: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "UniswapV3Pool",
        required_selectors: &[
            "slot0()",
            "liquidity()",
            "fee()",
            "tickSpacing()",
            "mint(address,int24,int24,uint128,bytes)",
            "burn(int24,int24,uint128)",
            "swap(address,bool,int256,uint160,bytes)",
            "collect(address,int24,int24,uint128,uint128)",
        ],
        optional_selectors: &[
            "factory()",
            "token0()",
            "token1()",
            "observe(uint32[])",
            "positions(bytes32)",
            "ticks(int24)",
            "flash(address,uint256,uint256,bytes)",
            "increaseObservationCardinalityNext(uint16)",
        ],
        expected_events: &[
            "Mint(address,address,int24,int24,uint128,uint256,uint256)",
            "Burn(address,int24,int24,uint128,uint256,uint256)",
            "Swap(address,address,int256,int256,uint160,uint128,int24)",
            "Collect(address,address,int24,int24,uint128,uint128)",
        ],
        discriminators: &["slot0()", "liquidity()", "fee()", "tickSpacing()"],
        priority: 0,
        composes: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "UniswapV3Router",
        required_selectors: &[
            "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
            "exactInput((bytes,address,uint256,uint256,uint256))",
            "exactOutputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
            "exactOutput((bytes,address,uint256,uint256,uint256))",
        ],
        optional_selectors: &[
            "multicall(bytes[])",
            "multicall(uint256,bytes[])",
            "unwrapWETH9(uint256,address)",
            "refundETH()",
            "selfPermit(address,uint256,uint256,uint8,bytes32,bytes32)",
            "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))",
            "exactInput((bytes,address,uint256,uint256))",
        ],
        expected_events: &[],
        discriminators: &[],
        priority: 0,
        composes: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "GnosisSafe",
        required_selectors: &[
            "getOwners()",
            "getThreshold()",
            "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
            "approvedHashes(address,bytes32)",
            "getModulesPaginated(address,uint256)",
            "getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)",
        ],
        optional_selectors: &[
            "nonce()",
            "checkSignatures(bytes32,bytes)",
            "checkNSignatures(address,bytes32,bytes,uint256)",
            "enableModule(address)",
            "disableModule(address,address)",
            "addOwnerWithThreshold(address,uint256)",
            "removeOwner(address,address,uint256)",
            "swapOwner(address,address,address)",
            "changeThreshold(uint256)",
            "approveHash(bytes32)",
        ],
        expected_events: &[
            "ExecutionSuccess(bytes32,uint256)",
            "ExecutionFailure(bytes32,uint256)",
            "AddedOwner(address)",
            "RemovedOwner(address)",
        ],
        discriminators: &[
            "getOwners()",
            "getThreshold()",
            "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
        ],
        priority: 0,
        composes: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Governor",
        required_selectors: &[
            "proposalThreshold()",
            "votingDelay()",
            "votingPeriod()",
            "quorum(uint256)",
            "state(uint256)",
            "propose(address[],uint256[],bytes[],string)",
            "execute(address[],uint256[],bytes[],bytes32)",
            "castVote(uint256,uint8)",
            "hasVoted(uint256,address)",
        ],
        optional_selectors: &[
            "name()",
            "version()",
            "quorumVotes()",
            "queue(uint256)",
            "cancel(uint256)",
            "castVoteWithReason(uint256,uint8,string)",
            "castVoteBySig(uint256,uint8,uint8,bytes32,bytes32)",
            "getVotes(address,uint256)",
        ],
        expected_events: &[
            "ProposalCreated(uint256,address,address[],uint256[],string[],bytes[],uint256,uint256,string)",
            "ProposalExecuted(uint256)",
            "VoteCast(address,uint256,uint8,uint256,string)",
        ],
        discriminators: &[
            "proposalThreshold()",
            "votingDelay()",
            "votingPeriod()",
            "propose(address[],uint256[],bytes[],string)",
        ],
        priority: 0,
        composes: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Timelock",
        required_selectors: &[
            "getMinDelay()",
            "isOperation(bytes32)",
            "schedule(address,uint256,bytes,bytes32,bytes32,uint256)",
            "execute(address,uint256,bytes,bytes32,bytes32)",
            "cancel(bytes32)",
            "hashOperation(address,uint256,bytes,bytes32,bytes32)",
        ],
        optional_selectors: &[
            "isOperationPending(bytes32)",
            "isOperationReady(bytes32)",
            "isOperationDone(bytes32)",
            "getTimestamp(bytes32)",
            "scheduleBatch(address[],uint256[],bytes[],bytes32,bytes32,uint256)",
            "executeBatch(address[],uint256[],bytes[],bytes32,bytes32)",
            "hashOperationBatch(address[],uint256[],bytes[],bytes32,bytes32)",
            "updateDelay(uint256)",
        ],
        expected_events: &[
            "CallScheduled(bytes32,uint256,address,uint256,bytes,bytes32,uint256)",
            "CallExecuted(bytes32,uint256,address,uint256,bytes)",
            "Cancelled(bytes32)",
            "MinDelayChange(uint256,uint256)",
        ],
        discriminators: &[
            "getMinDelay()",
            "schedule(address,uint256,bytes,bytes32,bytes32,uint256)",
            "execute(address,uint256,bytes,bytes32,bytes32)",
            "hashOperation(address,uint256,bytes,bytes32,bytes32)",
        ],
        priority: 0,
        composes: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "DiamondLoupe",
        required_selectors: &[
            "facets()",
            "facetFunctionSelectors(address)",
            "facetAddresses()",
            "facetAddress(bytes4)",
            "diamondCut((address,uint8,bytes4[])[])",
        ],
        optional_selectors: &["supportsInterface(bytes4)"],
        expected_events: &["DiamondCut((address,uint8,bytes4[])[],address,bytes)"],
        discriminators: &["facets()", "diamondCut((address,uint8,bytes4[])[])"],
        priority: 5,
        composes: &[],
        signal: ArchetypeSignal::None,
    },
    ArchetypeSpec {
        name: "Proxy",
        required_selectors: &[],
        optional_selectors: &[],
        expected_events: &[],
        discriminators: &[],
        priority: 5,
        composes: &[],
        signal: ArchetypeSignal::Proxy,
    },
    ArchetypeSpec {
        name: "Factory",
        required_selectors: &[],
        optional_selectors: &[],
        expected_events: &[],
        discriminators: &[],
        priority: 0,
        composes: &[],
        signal: ArchetypeSignal::Factory,
    },
];

fn compute_confidence(
    spec: &ArchetypeSpec,
    matched_required: usize,
    matched_optional: usize,
    matched_events: usize,
) -> u16 {
    if spec.required_selectors.is_empty() {
        return 0;
    }

    let total_required = spec.required_selectors.len();
    let total_events = spec.expected_events.len();
    let total_optional = spec.optional_selectors.len();

    // Events get 20% weight when the archetype defines expected events; otherwise the full score
    // comes from required selector coverage (no free event credit). Optional selectors can only
    // add a small bonus while required/event coverage is incomplete, so complete coverage is
    // always exactly 10_000 bps regardless of optional extensions.
    let mut score = if total_events > 0 {
        let required_score = 8_000u32 * matched_required as u32 / total_required as u32;
        let event_score = 2_000u32 * matched_events as u32 / total_events as u32;
        required_score + event_score
    } else {
        10_000u32 * matched_required as u32 / total_required as u32
    };
    if total_events > 0 && total_optional > 0 && score < 10_000 {
        score += 400u32 * matched_optional as u32 / total_optional as u32;
    }
    score.min(10_000) as u16
}

fn factory_confidence(
    has_create: bool,
    has_create2: bool,
    has_embedded_child_metadata: bool,
) -> u16 {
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

fn proxy_confidence(kind: &ProxyKind) -> u16 {
    match kind {
        ProxyKind::None => 0,
        ProxyKind::Eip1167MinimalProxy
        | ProxyKind::Eip7702Delegation
        | ProxyKind::Eip1967TransparentOrUups
        | ProxyKind::Eip1967BeaconProxy
        | ProxyKind::Eip1822Uups
        | ProxyKind::ZeppelinOsLegacyProxy => 10_000,
        ProxyKind::Eip2535Diamond => 9_500,
        ProxyKind::CustomDelegatecallProxy => 6_000,
    }
}

/// Collect instruction PCs statically reachable from entry PC 0 or any recovered dispatcher
/// function entry. Dead code after `STOP`/`RETURN`/`REVERT` is excluded so embedded selector,
/// event-topic, CREATE, and DELEGATECALL bytes cannot spoof archetype signals.
fn reachable_instruction_pcs(
    analysis: &ContractAnalysis,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeSet<usize> {
    let mut roots = vec![0usize];
    roots.extend(analysis.dispatch.functions.iter().map(|f| f.entry_pc));
    roots.sort_unstable();
    roots.dedup();

    let mut visited_blocks = BTreeSet::new();
    let mut queue = VecDeque::new();
    for root in roots {
        if cfg.blocks.contains_key(&root) && visited_blocks.insert(root) {
            queue.push_back(root);
        }
    }
    while let Some(pc) = queue.pop_front() {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if cfg.blocks.contains_key(&edge.target_pc) && visited_blocks.insert(edge.target_pc)
                {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }

    let mut reachable = BTreeSet::new();
    for block_pc in visited_blocks {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            for insn in &insns[block.insn_start..block.insn_end] {
                reachable.insert(insn.pc);
            }
        }
    }
    reachable
}

/// Classify a Stage 1+2 analysis into deterministically sorted archetype matches.
///
/// Selector-based archetypes require at least two required selectors (or all selectors for
/// single/two-selector specs) plus any discriminating selector signal, so single shared stubs do
/// not force-classify a contract. Signal-based archetypes (`Proxy`, `Factory`) are emitted only
/// with reachable bytecode evidence. Results are sorted by descending `confidence_bps`, then
/// descending hierarchy `priority`, then ascending `name` for deterministic tie-breaking.
fn classify_archetypes(
    analysis: &ContractAnalysis,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> Vec<ArchetypeMatch> {
    let reachable = reachable_instruction_pcs(analysis, insns, cfg);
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
        .filter(|e| reachable.contains(&e.pc))
        .map(|e| e.topic0.as_str())
        .collect();

    let has_create = insns
        .iter()
        .any(|i| reachable.contains(&i.pc) && i.opcode.byte == 0xf0);
    let has_create2 = insns
        .iter()
        .any(|i| reachable.contains(&i.pc) && i.opcode.byte == 0xf5);
    let reachable_delegatecall = insns
        .iter()
        .any(|i| reachable.contains(&i.pc) && i.opcode.byte == 0xf4);
    let proxy_detected = match analysis.proxy.kind {
        ProxyKind::None => false,
        ProxyKind::Eip1167MinimalProxy | ProxyKind::Eip7702Delegation => true,
        _ => reachable_delegatecall,
    };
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

        let has_discriminator = spec.discriminators.is_empty()
            || spec
                .discriminators
                .iter()
                .any(|sig| present_selectors.contains(selector_of(sig).as_str()));
        let min_required = spec.required_selectors.len().min(2);
        let emitted = match spec.signal {
            ArchetypeSignal::None => {
                matched_required >= min_required && matched_required > 0 && has_discriminator
            }
            ArchetypeSignal::Proxy => proxy_detected,
            ArchetypeSignal::Factory => has_create || has_create2,
        };
        if !emitted {
            continue;
        }

        let confidence_bps = match spec.signal {
            ArchetypeSignal::None => {
                compute_confidence(spec, matched_required, matched_optional, matched_events)
            }
            ArchetypeSignal::Proxy => proxy_confidence(&analysis.proxy.kind),
            ArchetypeSignal::Factory => {
                factory_confidence(has_create, has_create2, has_embedded_child_metadata)
            }
        };
        matches.push(ArchetypeMatch {
            name: spec.name,
            matched_required,
            total_required: spec.required_selectors.len(),
            matched_events,
            confidence_bps,
            missing_required,
            composes: Vec::new(),
            priority: spec.priority,
        });
    }

    // Resolve composed relations only against archetypes that were actually emitted.
    let emitted_names: BTreeSet<&str> = matches.iter().map(|m| m.name).collect();
    for spec in ARCHETYPE_SPECS {
        if spec.composes.is_empty() {
            continue;
        }
        if let Some(m) = matches.iter_mut().find(|m| m.name == spec.name) {
            m.composes = spec
                .composes
                .iter()
                .copied()
                .filter(|name| emitted_names.contains(name))
                .collect();
        }
    }

    matches.sort_by(|a, b| {
        b.confidence_bps
            .cmp(&a.confidence_bps)
            .then_with(|| b.priority.cmp(&a.priority))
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
    let (analysis, insns, cfg) = analyze_bytecode(code);
    let matches = classify_archetypes(&analysis, &insns, &cfg);
    assert_sorted_and_bounded(&matches);
    (analysis, matches)
}

fn assert_sorted_and_bounded(matches: &[ArchetypeMatch]) {
    for pair in matches.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        assert!(
            a.confidence_bps > b.confidence_bps
                || (a.confidence_bps == b.confidence_bps
                    && (a.priority > b.priority || (a.priority == b.priority && a.name <= b.name))),
            "matches must be sorted by confidence desc, priority desc, then name asc: {a:?} before {b:?}"
        );
    }
    for m in matches {
        let confidence = m.confidence();
        assert!(confidence.is_finite(), "non-finite confidence: {m:?}");
        assert!(
            (0.0..=1.0).contains(&confidence),
            "confidence out of [0.0, 1.0]: {m:?}"
        );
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
    assert_eq!(names, vec!["Erc20", "Erc2612Permit", "Ownable"]);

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

    // ERC-20 shares balanceOf/transferFrom/approve with ERC-721, but has no ERC-721-only
    // discriminator (ownerOf/getApproved/safeTransferFrom/tokenURI), so it must not emit
    // an ERC-721 candidate.
    assert!(
        find_match(&matches, "Erc721").is_none(),
        "ERC-20 contract must not be misclassified as ERC-721: {matches:?}"
    );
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

    // ERC-721 shares balanceOf/approve/transferFrom with ERC-20, but lacks
    // transfer/allowance/decimals discriminators, so it must not be classified as ERC-20.
    assert!(
        find_match(&matches, "Erc20").is_none(),
        "ERC-721 contract must not be misclassified as ERC-20: {matches:?}"
    );
    assert!(
        find_match(&matches, "Erc1155").is_none(),
        "ERC-721 must not be misclassified as ERC-1155: {matches:?}"
    );
    assert_eq!(
        matches,
        vec![find_match(&matches, "Erc721").unwrap().clone()]
    );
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
    eip1967.extend(hex_bytes(EIP1967_IMPL_SLOT));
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

fn keccak256_minus_one(input: &str) -> String {
    let mut bytes = hex_bytes(&keccak256_hex(input.as_bytes()));
    for byte in bytes.iter_mut().rev() {
        if *byte == 0 {
            *byte = 0xff;
        } else {
            *byte -= 1;
            break;
        }
    }
    format!(
        "0x{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn dead_log_bytes(events: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for &event in events {
        out.push(0x7f);
        out.extend(hex_bytes(&topic0_of(event)));
        // PUSH0 PUSH0 LOG1 STOP
        out.extend_from_slice(&[0x5f, 0x5f, 0xa1, 0x00]);
    }
    out
}

#[test]
fn canonical_abi_selectors_topics_and_eip1967_slot_are_exact() {
    let canonical_selectors = [
        ("totalSupply()", "0x18160ddd"),
        ("balanceOf(address)", "0x70a08231"),
        ("transfer(address,uint256)", "0xa9059cbb"),
        ("allowance(address,address)", "0xdd62ed3e"),
        ("approve(address,uint256)", "0x095ea7b3"),
        ("transferFrom(address,address,uint256)", "0x23b872dd"),
        ("ownerOf(uint256)", "0x6352211e"),
        ("safeTransferFrom(address,address,uint256)", "0x42842e0e"),
        (
            "safeTransferFrom(address,address,uint256,bytes)",
            "0xb88d4fde",
        ),
        ("getApproved(uint256)", "0x081812fc"),
        ("setApprovalForAll(address,bool)", "0xa22cb465"),
        ("isApprovedForAll(address,address)", "0xe985e9c5"),
        ("balanceOf(address,uint256)", "0x00fdd58e"),
        ("balanceOfBatch(address[],uint256[])", "0x4e1273f4"),
        (
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            "0x2eb2c2d6",
        ),
        ("asset()", "0x38d52e0f"),
        ("totalAssets()", "0x01e1d114"),
        ("convertToShares(uint256)", "0xc6e6f592"),
        ("convertToAssets(uint256)", "0x07a2d13a"),
        ("deposit(uint256,address)", "0x6e553f65"),
        ("mint(uint256,address)", "0x94bf804d"),
        ("withdraw(uint256,address,address)", "0xb460af94"),
        ("redeem(uint256,address,address)", "0xba087652"),
        ("deposit()", "0xd0e30db0"),
        ("withdraw(uint256)", "0x2e1a7d4d"),
        ("getReserves()", "0x0902f1ac"),
        ("token0()", "0x0dfe1681"),
        ("token1()", "0xd21220a7"),
        ("owner()", "0x8da5cb5b"),
        ("transferOwnership(address)", "0xf2fde38b"),
        ("renounceOwnership()", "0x715018a6"),
        ("hasRole(bytes32,address)", "0x91d14854"),
        ("getRoleAdmin(bytes32)", "0x248a9ca3"),
        ("grantRole(bytes32,address)", "0x2f2ff15d"),
        ("revokeRole(bytes32,address)", "0xd547741f"),
        ("renounceRole(bytes32,address)", "0x36568abe"),
        ("facets()", "0x7a0ed627"),
        (
            "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
            "0x6a761202",
        ),
        (
            "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
            "0x414bf389",
        ),
    ];
    for (signature, expected) in canonical_selectors {
        assert_eq!(
            selector_of(signature),
            expected,
            "canonical selector mismatch for {signature}"
        );
    }

    let canonical_topics = [
        (
            "Transfer(address,address,uint256)",
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        ),
        (
            "Approval(address,address,uint256)",
            "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
        ),
        (
            "ApprovalForAll(address,address,bool)",
            "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31",
        ),
        (
            "TransferSingle(address,address,address,uint256,uint256)",
            "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62",
        ),
        (
            "TransferBatch(address,address,address,uint256[],uint256[])",
            "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb",
        ),
        (
            "OwnershipTransferred(address,address)",
            "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0",
        ),
        (
            "RoleGranted(bytes32,address,address)",
            "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d",
        ),
        (
            "RoleRevoked(bytes32,address,address)",
            "0xf6391f5c32d9c69d2a47ea670b442974b53935d1edc7fd64eb21e047a839171b",
        ),
        (
            "Deposit(address,uint256)",
            "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c",
        ),
        (
            "Withdrawal(address,uint256)",
            "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65",
        ),
        (
            "Sync(uint112,uint112)",
            "0x1c411e9a96e071241c2f21f7726b17ae89e3cab4c78be50e062b03a9fffbbad1",
        ),
        (
            "Swap(address,uint256,uint256,uint256,uint256,address)",
            "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822",
        ),
        (
            "Deposit(address,address,uint256,uint256)",
            "0xdcbc1c05240f31ff3ad067ef1ee35ce4997762752e3a095284754544f4c709d7",
        ),
        (
            "Withdraw(address,address,address,uint256,uint256)",
            "0xfbde797d201c681b91056529119e0b02407c7bb96a4a2c75c01fc9667232c8db",
        ),
    ];
    for (signature, expected) in canonical_topics {
        assert_eq!(
            topic0_of(signature),
            expected,
            "canonical topic0 mismatch for {signature}"
        );
    }

    assert_eq!(
        EIP1967_IMPL_SLOT,
        keccak256_minus_one("eip1967.proxy.implementation")
    );
    assert_eq!(
        EIP1967_IMPL_SLOT,
        "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    );

    // Every constant in the spec table must be well formed and free of type typos.
    for spec in ARCHETYPE_SPECS {
        let mut seen_required = BTreeSet::new();
        for &signature in spec.required_selectors {
            assert!(
                !signature.contains(",256"),
                "malformed numeric type in {signature}"
            );
            let selector = selector_of(signature);
            assert_eq!(selector.len(), 10, "bad selector for {signature}");
            assert!(selector.starts_with("0x"));
            assert!(
                seen_required.insert(selector),
                "duplicate required selector {signature} in {}",
                spec.name
            );
        }
        for &signature in spec
            .optional_selectors
            .iter()
            .chain(spec.discriminators.iter())
        {
            assert!(
                !signature.contains(",256"),
                "malformed numeric type in {signature}"
            );
            let selector = selector_of(signature);
            assert_eq!(selector.len(), 10, "bad selector for {signature}");
            assert!(selector.starts_with("0x"));
        }
        for &event in spec.expected_events {
            assert!(!event.contains(",256"), "malformed event type in {event}");
            let topic = topic0_of(event);
            assert_eq!(topic.len(), 66, "bad topic0 for {event}");
            assert!(topic.starts_with("0x"));
        }
        if spec.signal == ArchetypeSignal::None {
            assert!(
                !spec.required_selectors.is_empty(),
                "selector archetype {} has no required selectors",
                spec.name
            );
        }
    }
}

#[test]
fn erc721_erc20_erc1155_disambiguation_and_negative_controls() {
    let erc20_selectors = [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "allowance(address,address)",
        "approve(address,uint256)",
        "transferFrom(address,address,uint256)",
    ];
    let erc20_events = [
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
    ];
    let code = build_contract(&erc20_selectors, &erc20_events, &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Erc20"]
    );
    let erc20 = find_match(&matches, "Erc20").expect("ERC-20 match");
    assert_eq!(erc20.confidence_bps, 10_000);
    assert_eq!(erc20.confidence(), 1.0);
    assert!(find_match(&matches, "Erc721").is_none());
    assert!(find_match(&matches, "Erc4626Vault").is_none());

    let erc721_selectors = [
        "balanceOf(address)",
        "ownerOf(uint256)",
        "safeTransferFrom(address,address,uint256)",
        "transferFrom(address,address,uint256)",
        "approve(address,uint256)",
        "setApprovalForAll(address,bool)",
        "getApproved(uint256)",
        "isApprovedForAll(address,address)",
    ];
    let erc721_events = [
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
        "ApprovalForAll(address,address,bool)",
    ];
    let code = build_contract(&erc721_selectors, &erc721_events, &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Erc721"]
    );
    assert_eq!(
        find_match(&matches, "Erc721")
            .expect("ERC-721")
            .confidence_bps,
        10_000
    );
    assert!(find_match(&matches, "Erc20").is_none());
    assert!(find_match(&matches, "Erc1155").is_none());

    let erc1155_selectors = [
        "balanceOf(address,uint256)",
        "balanceOfBatch(address[],uint256[])",
        "setApprovalForAll(address,bool)",
        "isApprovedForAll(address,address)",
        "safeTransferFrom(address,address,uint256,uint256,bytes)",
        "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
    ];
    let erc1155_events = [
        "TransferSingle(address,address,address,uint256,uint256)",
        "TransferBatch(address,address,address,uint256[],uint256[])",
    ];
    let code = build_contract(&erc1155_selectors, &erc1155_events, &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Erc1155"]
    );
    assert_eq!(
        find_match(&matches, "Erc1155")
            .expect("ERC-1155")
            .confidence_bps,
        10_000
    );

    // Single shared balanceOf stub must stay Unknown rather than force-classify.
    let code = build_contract(&["balanceOf(address)"], &[], &[]);
    let (_, matches) = classify_code(&code);
    assert!(
        matches.is_empty(),
        "single stub must stay Unknown: {matches:?}"
    );

    // Partial overlap with shared ERC-20/ERC-721 selectors and shared events, but zero
    // discriminating signals, must not produce a false high-confidence match.
    let code = build_contract(
        &[
            "balanceOf(address)",
            "approve(address,uint256)",
            "transferFrom(address,address,uint256)",
            "setApprovalForAll(address,bool)",
            "isApprovedForAll(address,address)",
        ],
        &erc20_events,
        &[],
    );
    let (_, matches) = classify_code(&code);
    assert!(
        matches.is_empty(),
        "shared-only selectors must not force-classify: {matches:?}"
    );

    // Pure math library / unknown ABI must stay Unknown.
    let code = build_contract(
        &[
            "add(uint256,uint256)",
            "mul(uint256,uint256)",
            "div(uint256,uint256)",
        ],
        &[],
        &[],
    );
    let (_, matches) = classify_code(&code);
    assert!(
        matches.is_empty(),
        "math library must stay Unknown: {matches:?}"
    );
}

#[test]
fn erc4626_vault_composite_with_erc20_ranks_vault_primary() {
    let selectors = [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "allowance(address,address)",
        "approve(address,uint256)",
        "transferFrom(address,address,uint256)",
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
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
        "Deposit(address,address,uint256,uint256)",
        "Withdraw(address,address,address,uint256,uint256)",
    ];
    let code = build_contract(&selectors, &events, &[]);
    let (_, matches) = classify_code(&code);

    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Erc4626Vault", "Erc20"]
    );
    let vault = find_match(&matches, "Erc4626Vault").expect("vault match");
    assert_eq!(vault.confidence_bps, 10_000);
    assert_eq!(vault.composes, vec!["Erc20"]);
    let erc20 = find_match(&matches, "Erc20").expect("secondary ERC-20 match");
    assert_eq!(erc20.confidence_bps, 10_000);
    assert!(erc20.composes.is_empty());
    assert!(matches[0].priority > matches[1].priority);
}

#[test]
fn weth_safe_governor_timelock_diamond_and_proxy_edge_cases() {
    let weth_selectors = [
        "deposit()",
        "withdraw(uint256)",
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "allowance(address,address)",
        "approve(address,uint256)",
        "transferFrom(address,address,uint256)",
    ];
    let weth_events = [
        "Deposit(address,uint256)",
        "Withdrawal(address,uint256)",
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
    ];
    let code = build_contract(&weth_selectors, &weth_events, &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Weth", "Erc20"]
    );
    let weth = find_match(&matches, "Weth").expect("WETH match");
    assert_eq!(weth.matched_required, 2);
    assert_eq!(weth.matched_events, 2);
    assert_eq!(weth.confidence_bps, 10_000);
    assert_eq!(weth.composes, vec!["Erc20"]);

    let safe_selectors = [
        "getOwners()",
        "getThreshold()",
        "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
        "approvedHashes(address,bytes32)",
        "getModulesPaginated(address,uint256)",
        "getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)",
    ];
    let safe_events = [
        "ExecutionSuccess(bytes32,uint256)",
        "ExecutionFailure(bytes32,uint256)",
        "AddedOwner(address)",
        "RemovedOwner(address)",
    ];
    let code = build_contract(&safe_selectors, &safe_events, &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["GnosisSafe"]
    );
    assert_eq!(
        find_match(&matches, "GnosisSafe")
            .expect("Safe match")
            .confidence_bps,
        10_000
    );

    let governor_selectors = [
        "proposalThreshold()",
        "votingDelay()",
        "votingPeriod()",
        "quorum(uint256)",
        "state(uint256)",
        "propose(address[],uint256[],bytes[],string)",
        "execute(address[],uint256[],bytes[],bytes32)",
        "castVote(uint256,uint8)",
        "hasVoted(uint256,address)",
    ];
    let governor_events = [
        "ProposalCreated(uint256,address,address[],uint256[],string[],bytes[],uint256,uint256,string)",
        "ProposalExecuted(uint256)",
        "VoteCast(address,uint256,uint8,uint256,string)",
    ];
    let code = build_contract(&governor_selectors, &governor_events, &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Governor"]
    );
    assert_eq!(
        find_match(&matches, "Governor")
            .expect("Governor match")
            .confidence_bps,
        10_000
    );

    let timelock_selectors = [
        "getMinDelay()",
        "isOperation(bytes32)",
        "schedule(address,uint256,bytes,bytes32,bytes32,uint256)",
        "execute(address,uint256,bytes,bytes32,bytes32)",
        "cancel(bytes32)",
        "hashOperation(address,uint256,bytes,bytes32,bytes32)",
    ];
    let timelock_events = [
        "CallScheduled(bytes32,uint256,address,uint256,bytes,bytes32,uint256)",
        "CallExecuted(bytes32,uint256,address,uint256,bytes)",
        "Cancelled(bytes32)",
        "MinDelayChange(uint256,uint256)",
    ];
    let code = build_contract(&timelock_selectors, &timelock_events, &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Timelock"]
    );
    assert_eq!(
        find_match(&matches, "Timelock")
            .expect("Timelock match")
            .confidence_bps,
        10_000
    );

    let v3_pool_selectors = [
        "slot0()",
        "liquidity()",
        "fee()",
        "tickSpacing()",
        "mint(address,int24,int24,uint128,bytes)",
        "burn(int24,int24,uint128)",
        "swap(address,bool,int256,uint160,bytes)",
        "collect(address,int24,int24,uint128,uint128)",
    ];
    let v3_pool_events = [
        "Mint(address,address,int24,int24,uint128,uint256,uint256)",
        "Burn(address,int24,int24,uint128,uint256,uint256)",
        "Swap(address,address,int256,int256,uint160,uint128,int24)",
        "Collect(address,address,int24,int24,uint128,uint128)",
    ];
    let code = build_contract(&v3_pool_selectors, &v3_pool_events, &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["UniswapV3Pool"]
    );
    assert_eq!(
        find_match(&matches, "UniswapV3Pool")
            .expect("Uniswap V3 pool match")
            .confidence_bps,
        10_000
    );

    let v3_router_selectors = [
        "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
        "exactInput((bytes,address,uint256,uint256,uint256))",
        "exactOutputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
        "exactOutput((bytes,address,uint256,uint256,uint256))",
    ];
    let code = build_contract(&v3_router_selectors, &[], &[]);
    let (_, matches) = classify_code(&code);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["UniswapV3Router"]
    );
    assert_eq!(
        find_match(&matches, "UniswapV3Router")
            .expect("Uniswap V3 router match")
            .confidence_bps,
        10_000
    );

    let diamond_selectors = [
        "facets()",
        "facetFunctionSelectors(address)",
        "facetAddresses()",
        "facetAddress(bytes4)",
        "diamondCut((address,uint8,bytes4[])[])",
    ];
    let diamond_events = ["DiamondCut((address,uint8,bytes4[])[],address,bytes)"];
    let code = build_contract(&diamond_selectors, &diamond_events, &[0xf4]);
    let (analysis, matches) = classify_code(&code);
    assert_eq!(analysis.proxy.kind, ProxyKind::Eip2535Diamond);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["DiamondLoupe", "Proxy"]
    );
    assert_eq!(
        find_match(&matches, "DiamondLoupe")
            .expect("DiamondLoupe match")
            .confidence_bps,
        10_000
    );
    assert_eq!(
        find_match(&matches, "Proxy")
            .expect("Proxy match")
            .confidence_bps,
        9_500
    );

    // Generic ambiguous DELEGATECALL proxy must have calibrated (non-maximal) confidence.
    let custom_proxy = [0x5f, 0x5f, 0x5f, 0x5f, 0xf4, 0x00];
    let (analysis, matches) = classify_code(&custom_proxy);
    assert_eq!(analysis.proxy.kind, ProxyKind::CustomDelegatecallProxy);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Proxy"]
    );
    let proxy = find_match(&matches, "Proxy").expect("Proxy match");
    assert_eq!(proxy.confidence_bps, 6_000);
    assert!(proxy.confidence() < 1.0);

    // EIP-1167 minimal proxy must remain Proxy-only, never a DeFi archetype.
    let eip1167 = hex_bytes(
        "0x363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3",
    );
    let (_, matches) = classify_code(&eip1167);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Proxy"]
    );
}

#[test]
fn spoofed_selectors_events_and_dead_code_are_rejected() {
    // Real dispatcher handles only `balanceOf(address)`; every other ERC-20 selector and the
    // Transfer event live as dead bytes after STOP and must be ignored.
    let mut code = build_contract(&["balanceOf(address)"], &[], &[]);
    for signature in [
        "totalSupply()",
        "transfer(address,uint256)",
        "allowance(address,address)",
        "approve(address,uint256)",
        "transferFrom(address,address,uint256)",
    ] {
        code.push(0x63);
        code.extend(hex_bytes(&selector_of(signature)));
        code.push(0x50); // PUSH4 sel POP, unreachable after STOP
    }
    code.extend(dead_log_bytes(&["Transfer(address,address,uint256)"]));
    let (analysis, matches) = classify_code(&code);
    assert_eq!(analysis.dispatch.functions.len(), 1);
    assert!(
        matches.is_empty(),
        "dead selector/event bytes must not classify contract: {matches:?}"
    );

    // Selector bytes embedded in reachable PUSH32 data, not an actual dispatcher.
    let mut data_only = Vec::new();
    for signature in [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "allowance(address,address)",
        "approve(address,uint256)",
        "transferFrom(address,address,uint256)",
    ] {
        data_only.push(0x7f);
        data_only.extend(hex_bytes(&selector_of(signature)));
        data_only.resize(data_only.len() + 28, 0x00);
        data_only.push(0x50); // POP
    }
    data_only.push(0x00);
    let (analysis, matches) = classify_code(&data_only);
    assert!(analysis.dispatch.functions.is_empty());
    assert!(
        matches.is_empty(),
        "data-only selectors must not match: {matches:?}"
    );

    // Dead CREATE2 after an initial STOP must not trigger Factory.
    let dead_factory = [0x00, 0x5f, 0x5f, 0x5f, 0x5f, 0xf5, 0x00];
    let (_, matches) = classify_code(&dead_factory);
    assert!(
        matches.is_empty(),
        "dead CREATE2 must not match: {matches:?}"
    );

    // Dead EIP-1967 slot/DELEGATECALL after STOP: raw detection may see the pattern, but the
    // classifier must require reachable delegation evidence.
    let mut dead_proxy = vec![0x00, 0x7f];
    dead_proxy.extend(hex_bytes(EIP1967_IMPL_SLOT));
    dead_proxy.extend_from_slice(&[0x5f, 0x54, 0x50, 0x5f, 0x5f, 0x5f, 0x5f, 0xf4, 0x00]);
    let (analysis, matches) = classify_code(&dead_proxy);
    assert_eq!(analysis.proxy.kind, ProxyKind::Eip1967TransparentOrUups);
    assert!(
        matches.is_empty(),
        "unreachable DELEGATECALL must not emit Proxy: {matches:?}"
    );

    // Dead Transfer log after STOP must not satisfy expected events for a partial ERC-20.
    let mut code = build_contract(
        &[
            "totalSupply()",
            "balanceOf(address)",
            "transfer(address,uint256)",
        ],
        &[],
        &[],
    );
    code.extend(dead_log_bytes(&["Transfer(address,address,uint256)"]));
    let (_, matches) = classify_code(&code);
    let erc20 = find_match(&matches, "Erc20").expect("partial ERC-20 match");
    assert_eq!(
        erc20.matched_events, 0,
        "dead LOG bytes must not count as events"
    );
    assert_eq!(erc20.confidence_bps, 4_000);
}

#[test]
fn deterministic_tie_breaking_and_repeated_runs() {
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
        "hasRole(bytes32,address)",
        "getRoleAdmin(bytes32)",
        "grantRole(bytes32,address)",
        "revokeRole(bytes32,address)",
        "renounceRole(bytes32,address)",
    ];
    let events = [
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
        "OwnershipTransferred(address,address)",
        "RoleGranted(bytes32,address,address)",
        "RoleRevoked(bytes32,address,address)",
    ];
    let code = build_contract(&selectors, &events, &[]);
    let (_, baseline) = classify_code(&code);
    assert_eq!(
        baseline.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["AccessControl", "Erc20", "Erc2612Permit", "Ownable"]
    );
    assert!(baseline.iter().all(|m| m.confidence_bps == 10_000));
    for _ in 0..32 {
        let (_, matches) = classify_code(&code);
        assert_eq!(matches, baseline);
    }
}

#[test]
fn adversarial_24kib_500_selector_contract_is_bounded_and_does_not_panic() {
    let mut signatures: Vec<String> = [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "allowance(address,address)",
        "approve(address,uint256)",
        "transferFrom(address,address,uint256)",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    for i in 0..494 {
        signatures.push(format!("flood_{i}(uint256)"));
    }
    let selector_refs: Vec<&str> = signatures.iter().map(String::as_str).collect();
    let mut code = build_contract(
        &selector_refs,
        &[
            "Transfer(address,address,uint256)",
            "Approval(address,address,uint256)",
        ],
        &[],
    );
    let target_len = 24 * 1024;
    assert!(code.len() < target_len);
    while code.len() + 4 <= target_len {
        // Dead PUSH0 POP padding after the terminal STOP.
        code.extend_from_slice(&[0x5f, 0x50]);
    }
    while code.len() + 2 < target_len {
        code.push(0x00);
    }
    code.push(0x00);
    code.push(0x01); // Avoid looking like a valid trailing CBOR metadata length.
    assert_eq!(code.len(), target_len);

    let start = std::time::Instant::now();
    let (analysis, matches) = classify_code(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "24 KiB selector-flood classification took {elapsed:?}"
    );
    assert_eq!(analysis.dispatch.functions.len(), 500);
    assert_eq!(
        matches.iter().map(|m| m.name).collect::<Vec<_>>(),
        vec!["Erc20"]
    );
    let erc20 = find_match(&matches, "Erc20").expect("ERC-20 match");
    assert_eq!(erc20.confidence_bps, 10_000);
    assert!(erc20.confidence().is_finite());
    let (_, repeat) = classify_code(&code);
    assert_eq!(repeat, matches);
}
