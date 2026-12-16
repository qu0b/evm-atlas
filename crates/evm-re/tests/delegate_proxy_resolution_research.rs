//! Stage-3 research prototype: offline multi-hop proxy chain resolution, selector-clash
//! detection, upgradeability-authority classification, and deterministic JSON/DOT reporting.
//!
//! This module lives entirely in an integration test so it stays conflict-free with Wave-1
//! `crates/evm-re/src/` changes. It reuses the public `evm-re` disassembler, proxy detector,
//! CFG builder, and selector dispatcher analysis.

use evm_re::disasm::disassemble;
use evm_re::proxy::{ProxyKind, detect_proxy};
use evm_re::{analyze_bytecode, keccak256_hex};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Strict maximum number of proxy/beacon resolution hops.
const MAX_HOPS: usize = 8;

const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT: &str =
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const EIP1967_ADMIN_SLOT: &str =
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1822_PROXIABLE_SLOT: &str =
    "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";

const SLOT_ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";
const DEAD_ADDRESS: &str = "0x000000000000000000000000000000000000dead";
/// ERC-7201 namespaced storage location used by OpenZeppelin v5 `Initializable`.
const OZ_INITIALIZABLE_SLOT: &str =
    "0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00";

const SELECTOR_INITIALIZE: &str = "0x8129fc1c";
const SELECTOR_UPGRADE_TO: &str = "0x3659cfe6";
const SELECTOR_TRANSFER_OWNERSHIP: &str = "0xf2fde38b";
const SELECTOR_OWNER: &str = "0x8da5cb5b";
const SELECTOR_ADMIN: &str = "0xf851a440";
const SELECTOR_IMPLEMENTATION: &str = "0x5c60da1b";

// ---------------------------------------------------------------------------
// Deterministic offline snapshot
// ---------------------------------------------------------------------------

/// In-memory offline chain snapshot: runtime bytecode per address, 32-byte storage words per
/// `(address, slot)`, and pre-decoded EIP-2535 `facets()` results per diamond address.
#[derive(Debug, Clone, Default)]
struct Snapshot {
    code: BTreeMap<String, Vec<u8>>,
    storage: BTreeMap<(String, String), [u8; 32]>,
    diamond_facets: BTreeMap<String, Vec<String>>,
}

impl Snapshot {
    fn insert_code(&mut self, address: &str, code: Vec<u8>) {
        self.code.insert(normalize_address(address), code);
    }

    fn set_storage_word(&mut self, address: &str, slot: &str, word: [u8; 32]) {
        self.storage
            .insert((normalize_address(address), normalize_slot(slot)), word);
    }

    fn set_slot_address(&mut self, address: &str, slot: &str, value: &str) {
        self.set_storage_word(address, slot, address_to_word(value));
    }

    fn set_diamond_facets(&mut self, address: &str, facets: &[String]) {
        let mut sorted: Vec<String> = facets.iter().map(|f| normalize_address(f)).collect();
        sorted.sort();
        sorted.dedup();
        self.diamond_facets
            .insert(normalize_address(address), sorted);
    }

    fn code(&self, address: &str) -> &[u8] {
        self.code
            .get(&normalize_address(address))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn word(&self, address: &str, slot: &str) -> Option<[u8; 32]> {
        self.storage
            .get(&(normalize_address(address), normalize_slot(slot)))
            .copied()
    }

    fn slot_address(&self, address: &str, slot: &str) -> Option<String> {
        self.word(address, slot)
            .and_then(|word| word_to_address(&word))
    }

    fn diamond_facets(&self, address: &str) -> Vec<String> {
        self.diamond_facets
            .get(&normalize_address(address))
            .cloned()
            .unwrap_or_default()
    }
}

fn normalize_address(input: &str) -> String {
    let stripped = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .unwrap_or(input.trim());
    format!("0x{}", stripped.to_ascii_lowercase())
}

fn normalize_slot(input: &str) -> String {
    let stripped = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .unwrap_or(input.trim());
    format!("0x{:0>64}", stripped.to_ascii_lowercase())
}

fn slot_hex(value: u64) -> String {
    format!("0x{value:064x}")
}

fn parse_address_bytes(address: &str) -> [u8; 20] {
    let normalized = normalize_address(address);
    let stripped = normalized.strip_prefix("0x").unwrap_or(&normalized);
    let mut out = [0u8; 20];
    if let Ok(bytes) = hex::decode(stripped)
        && bytes.len() == 20
    {
        out.copy_from_slice(&bytes);
    }
    out
}

fn address_to_word(address: &str) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(&parse_address_bytes(address));
    word
}

fn word_to_address(word: &[u8; 32]) -> Option<String> {
    if word[12..32].iter().all(|&b| b == 0) {
        None
    } else {
        Some(format!("0x{}", hex::encode(&word[12..32])))
    }
}

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum ResolvedKind {
    Direct,
    Eip1167Clone,
    Eip1967Transparent,
    Eip1967Uups,
    Eip1967Beacon,
    Beacon,
    Eip1822Uups,
    LegacySlot0,
    Eip2535Diamond,
}

impl ResolvedKind {
    fn as_str(self) -> &'static str {
        match self {
            ResolvedKind::Direct => "direct",
            ResolvedKind::Eip1167Clone => "eip1167_clone",
            ResolvedKind::Eip1967Transparent => "eip1967_transparent",
            ResolvedKind::Eip1967Uups => "eip1967_uups",
            ResolvedKind::Eip1967Beacon => "eip1967_beacon",
            ResolvedKind::Beacon => "beacon",
            ResolvedKind::Eip1822Uups => "eip1822_uups",
            ResolvedKind::LegacySlot0 => "legacy_slot0",
            ResolvedKind::Eip2535Diamond => "eip2535_diamond",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Authority {
    ImmutableClone,
    RenouncedAdmin,
    TimelockGoverned,
    MultisigControlled,
    EoaControlled,
    UupsSelfUpgradeable,
}

impl Authority {
    fn as_str(self) -> &'static str {
        match self {
            Authority::ImmutableClone => "immutable_clone",
            Authority::RenouncedAdmin => "renounced_admin",
            Authority::TimelockGoverned => "timelock_governed",
            Authority::MultisigControlled => "multisig_controlled",
            Authority::EoaControlled => "eoa_controlled",
            Authority::UupsSelfUpgradeable => "uups_self_upgradeable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Critical,
    High,
    Info,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum FindingKind {
    ProxyCycle,
    EmptyOrEoaImplementation,
    UninitializedUupsImplementation,
    SelectorClash,
    MaxHopsExceeded,
    TransparentAdminSeparated,
    TransparentAdminNotSeparated,
}

impl FindingKind {
    fn as_str(self) -> &'static str {
        match self {
            FindingKind::ProxyCycle => "proxy_cycle",
            FindingKind::EmptyOrEoaImplementation => "empty_or_eoa_implementation",
            FindingKind::UninitializedUupsImplementation => "uninitialized_uups_implementation",
            FindingKind::SelectorClash => "selector_clash",
            FindingKind::MaxHopsExceeded => "max_hops_exceeded",
            FindingKind::TransparentAdminSeparated => "transparent_admin_separated",
            FindingKind::TransparentAdminNotSeparated => "transparent_admin_not_separated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Finding {
    kind: FindingKind,
    severity: Severity,
    address: Option<String>,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Hop {
    address: String,
    kind: ResolvedKind,
    target: Option<String>,
    admin: Option<String>,
    facets: Vec<String>,
    selectors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ChainReport {
    start: String,
    root_kind: ResolvedKind,
    hops: Vec<Hop>,
    implementation: Option<String>,
    facets: Vec<String>,
    implementation_selectors: Vec<String>,
    effective_selectors: Vec<String>,
    authority: Option<Authority>,
    authority_controller: Option<String>,
    findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ResearchReport {
    schema: &'static str,
    snapshot_contracts: usize,
    chains: Vec<ChainReport>,
    findings: Vec<Finding>,
}

// ---------------------------------------------------------------------------
// Bytecode helpers
// ---------------------------------------------------------------------------

fn selector_of(signature: &str) -> String {
    let hash = keccak256_hex(signature.as_bytes());
    format!("0x{}", &hash[2..10])
}

fn selector_bytes(hex_selector: &str) -> [u8; 4] {
    let stripped = hex_selector
        .strip_prefix("0x")
        .or_else(|| hex_selector.strip_prefix("0X"))
        .unwrap_or(hex_selector);
    let decoded = hex::decode(stripped).unwrap_or_default();
    let mut out = [0u8; 4];
    if decoded.len() == 4 {
        out.copy_from_slice(&decoded);
    }
    out
}

fn contract_selectors(code: &[u8]) -> Vec<String> {
    if code.is_empty() {
        return Vec::new();
    }
    let (analysis, _, _) = analyze_bytecode(code);
    let mut set = BTreeSet::new();
    for function in &analysis.dispatch.functions {
        set.insert(function.selector.clone());
    }
    set.into_iter().collect()
}

fn transparent_admin_gate(code: &[u8]) -> bool {
    let slot = hex::decode(EIP1967_ADMIN_SLOT.trim_start_matches("0x")).unwrap_or_default();
    let insns = disassemble(code);
    for (slot_idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x7f || insn.immediate.as_slice() != slot.as_slice() {
            continue;
        }
        let start = slot_idx.saturating_sub(24);
        let end = (slot_idx + 24).min(insns.len());
        let window = &insns[start..end];
        let has_caller = window.iter().any(|i| i.opcode.byte == 0x33);
        let has_sload = window.iter().any(|i| i.opcode.byte == 0x54);
        let has_eq = window.iter().any(|i| i.opcode.byte == 0x14);
        let has_jumpi = window.iter().any(|i| i.opcode.byte == 0x57);
        if has_caller && has_sload && has_eq && has_jumpi {
            return true;
        }
    }
    false
}

fn getter_storage_slot(code: &[u8], selector: &str) -> Option<u64> {
    let (analysis, insns, cfg) = analyze_bytecode(code);
    let function = analysis
        .dispatch
        .functions
        .iter()
        .find(|f| f.selector == selector)?;
    let block = cfg.blocks.get(&function.entry_pc)?;
    let slice = &insns[block.insn_start..block.insn_end];
    let sload_idx = slice.iter().position(|i| i.opcode.byte == 0x54)?;
    slice[..sload_idx]
        .iter()
        .rev()
        .find(|i| i.opcode.is_push())
        .and_then(|i| i.imm_as_u64())
}

fn resolve_getter_address(snapshot: &Snapshot, contract: &str, selector: &str) -> Option<String> {
    let code = snapshot.code(contract);
    if code.is_empty() {
        return None;
    }
    let slot = getter_storage_slot(code, selector)?;
    let word = snapshot.word(contract, &slot_hex(slot))?;
    let address = word_to_address(&word)?;
    if address == ZERO_ADDRESS {
        None
    } else {
        Some(address)
    }
}

fn resolve_beacon_implementation(snapshot: &Snapshot, beacon: &str) -> Option<String> {
    resolve_getter_address(snapshot, beacon, SELECTOR_IMPLEMENTATION)
        .or_else(|| snapshot.slot_address(beacon, EIP1967_IMPL_SLOT))
        .or_else(|| snapshot.slot_address(beacon, SLOT_ZERO))
}

fn snapshot_marked_initialized(
    snapshot: &Snapshot,
    address: &str,
    initializer_slots: &BTreeSet<u64>,
) -> bool {
    let normalized = normalize_address(address);
    for slot in initializer_slots {
        if let Some(word) = snapshot.word(&normalized, &slot_hex(*slot))
            && word.iter().any(|&b| b != 0)
        {
            return true;
        }
    }
    if let Some(word) = snapshot.word(&normalized, OZ_INITIALIZABLE_SLOT)
        && word.iter().any(|&b| b != 0)
    {
        return true;
    }
    // `_disableInitializers()` writes `type(uint8).max` / `type(uint64).max` into the
    // initializer slot; catch it even when the slot cannot be recovered from the bytecode.
    for ((addr, _slot), word) in &snapshot.storage {
        if addr == &normalized && word.contains(&0xff) {
            return true;
        }
    }
    false
}

fn is_uninitialized_uups_implementation(
    snapshot: &Snapshot,
    address: &str,
    code: &[u8],
    selectors: &BTreeSet<String>,
) -> bool {
    if !selectors.contains(SELECTOR_INITIALIZE) || !selectors.contains(SELECTOR_UPGRADE_TO) {
        return false;
    }
    let (analysis, insns, cfg) = analyze_bytecode(code);
    let Some(init_fn) = analysis
        .dispatch
        .functions
        .iter()
        .find(|f| f.selector == SELECTOR_INITIALIZE)
    else {
        return false;
    };
    let reachable = cfg.reachable_from(init_fn.entry_pc, 64);
    let mut initializer_slots: BTreeSet<u64> = BTreeSet::new();
    let mut access_guarded = false;
    for pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let mut block_has_caller_or_origin = false;
        let mut block_has_comparison = false;
        let mut block_has_branch = false;
        for (idx, insn) in slice.iter().enumerate() {
            match insn.opcode.byte {
                0x33 | 0x32 => block_has_caller_or_origin = true,
                0x54 => {
                    if let Some(slot) = slice[..idx]
                        .iter()
                        .rev()
                        .find(|i| i.opcode.is_push())
                        .and_then(|i| i.imm_as_u64())
                    {
                        initializer_slots.insert(slot);
                    }
                }
                0x03 | 0x10 | 0x11 | 0x12 | 0x14 | 0x15 => block_has_comparison = true,
                0x57 | 0x2f | 0xfd => block_has_branch = true,
                _ => {}
            }
        }
        if block_has_caller_or_origin && block_has_comparison && block_has_branch {
            access_guarded = true;
        }
    }
    // If the implementation's own storage already records the initializer as run
    // (e.g. `_disableInitializers()` set it to 255), this is a hardened UUPS implementation.
    let mut candidate_slots = initializer_slots;
    candidate_slots.insert(0);
    if snapshot_marked_initialized(snapshot, address, &candidate_slots) {
        return false;
    }
    // A CALLER/ORIGIN comparison that conditionally branches or reverts protects `initialize`
    // even when the initializer storage slot is zero.
    if access_guarded {
        return false;
    }
    // A bare SLOAD initializer modifier is still callable while storage is zero, so an
    // implementation that was never initialized remains exploitable.
    true
}

// ---------------------------------------------------------------------------
// Proxy classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AddressProfile {
    kind: ResolvedKind,
    target: Option<String>,
    beacon: Option<String>,
    admin: Option<String>,
    facets: Vec<String>,
    transparent_gate: bool,
    own_selectors: Vec<String>,
}

fn classify_address(snapshot: &Snapshot, address: &str) -> AddressProfile {
    let code = snapshot.code(address);
    if code.is_empty() {
        return AddressProfile {
            kind: ResolvedKind::Direct,
            target: None,
            beacon: None,
            admin: None,
            facets: Vec::new(),
            transparent_gate: false,
            own_selectors: Vec::new(),
        };
    }

    let insns = disassemble(code);
    let own_selectors = contract_selectors(code);
    let proxy_info = detect_proxy(code, &insns);

    match proxy_info.kind {
        ProxyKind::Eip1167MinimalProxy => AddressProfile {
            kind: ResolvedKind::Eip1167Clone,
            target: proxy_info.static_target.as_deref().map(normalize_address),
            beacon: None,
            admin: None,
            facets: Vec::new(),
            transparent_gate: false,
            own_selectors: Vec::new(),
        },
        ProxyKind::Eip1967BeaconProxy => {
            let beacon = snapshot.slot_address(address, EIP1967_BEACON_SLOT);
            AddressProfile {
                kind: ResolvedKind::Eip1967Beacon,
                target: None,
                beacon,
                admin: None,
                facets: Vec::new(),
                transparent_gate: false,
                own_selectors,
            }
        }
        ProxyKind::Eip1967TransparentOrUups => {
            let impl_addr = snapshot.slot_address(address, EIP1967_IMPL_SLOT);
            let beacon = snapshot.slot_address(address, EIP1967_BEACON_SLOT);
            let admin = snapshot.slot_address(address, EIP1967_ADMIN_SLOT);
            let gate = transparent_admin_gate(code);
            if impl_addr.is_none() && beacon.is_some() {
                AddressProfile {
                    kind: ResolvedKind::Eip1967Beacon,
                    target: None,
                    beacon,
                    admin: None,
                    facets: Vec::new(),
                    transparent_gate: false,
                    own_selectors,
                }
            } else if admin.is_some() || gate {
                AddressProfile {
                    kind: ResolvedKind::Eip1967Transparent,
                    target: impl_addr,
                    beacon: None,
                    admin,
                    facets: Vec::new(),
                    transparent_gate: gate,
                    own_selectors,
                }
            } else {
                AddressProfile {
                    kind: ResolvedKind::Eip1967Uups,
                    target: impl_addr,
                    beacon: None,
                    admin: None,
                    facets: Vec::new(),
                    transparent_gate: false,
                    own_selectors,
                }
            }
        }
        ProxyKind::Eip1822Uups => AddressProfile {
            kind: ResolvedKind::Eip1822Uups,
            target: snapshot.slot_address(address, EIP1822_PROXIABLE_SLOT),
            beacon: None,
            admin: None,
            facets: Vec::new(),
            transparent_gate: false,
            own_selectors,
        },
        ProxyKind::Eip2535Diamond => AddressProfile {
            kind: ResolvedKind::Eip2535Diamond,
            target: None,
            beacon: None,
            admin: None,
            facets: snapshot.diamond_facets(address),
            transparent_gate: false,
            own_selectors,
        },
        ProxyKind::CustomDelegatecallProxy | ProxyKind::ZeppelinOsLegacyProxy => {
            if let Some(target) = snapshot.slot_address(address, SLOT_ZERO) {
                AddressProfile {
                    kind: ResolvedKind::LegacySlot0,
                    target: Some(target),
                    beacon: None,
                    admin: None,
                    facets: Vec::new(),
                    transparent_gate: false,
                    own_selectors,
                }
            } else {
                AddressProfile {
                    kind: ResolvedKind::Direct,
                    target: None,
                    beacon: None,
                    admin: None,
                    facets: Vec::new(),
                    transparent_gate: false,
                    own_selectors,
                }
            }
        }
        _ => AddressProfile {
            kind: ResolvedKind::Direct,
            target: None,
            beacon: None,
            admin: None,
            facets: Vec::new(),
            transparent_gate: false,
            own_selectors,
        },
    }
}

// ---------------------------------------------------------------------------
// Authority classification
// ---------------------------------------------------------------------------

fn timelock_markers() -> BTreeSet<String> {
    [
        "execute(address,uint256,bytes)",
        "schedule(address,uint256,bytes)",
        "executeBatch(address[],uint256[],bytes[],bytes32,bytes32)",
        "scheduleBatch(address[],uint256[],bytes[],bytes32,uint256,uint256,uint256)",
        "getMinDelay()",
    ]
    .into_iter()
    .map(selector_of)
    .collect()
}

fn multisig_markers() -> BTreeSet<String> {
    [
        "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
        "submitTransaction(address,uint256,bytes)",
        "confirmTransaction(uint256)",
        "getOwners()",
        "getThreshold()",
    ]
    .into_iter()
    .map(selector_of)
    .collect()
}

fn is_renounced_address(address: &str) -> bool {
    let normalized = normalize_address(address);
    normalized == ZERO_ADDRESS || normalized == DEAD_ADDRESS
}

fn classify_controller(snapshot: &Snapshot, controller: &str) -> (Authority, Option<String>) {
    let timelock = timelock_markers();
    let multisig = multisig_markers();
    let mut current = normalize_address(controller);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    for _ in 0..=MAX_HOPS {
        if is_renounced_address(&current) {
            return (Authority::RenouncedAdmin, None);
        }
        if !visited.insert(current.clone()) {
            return (Authority::MultisigControlled, Some(current));
        }
        let code = snapshot.code(&current);
        if code.is_empty() {
            return (Authority::EoaControlled, Some(current));
        }
        let selectors: BTreeSet<String> = contract_selectors(code).into_iter().collect();
        if selectors.iter().any(|s| timelock.contains(s)) {
            return (Authority::TimelockGoverned, Some(current));
        }
        if selectors.iter().any(|s| multisig.contains(s)) {
            return (Authority::MultisigControlled, Some(current));
        }
        // Follow owner()/admin() getters through ProxyAdmin-style governance contracts.
        let mut advanced = false;
        for getter in [SELECTOR_OWNER, SELECTOR_ADMIN] {
            let Some(slot) = getter_storage_slot(code, getter) else {
                continue;
            };
            let Some(word) = snapshot.word(&current, &slot_hex(slot)) else {
                continue;
            };
            match word_to_address(&word) {
                None => return (Authority::RenouncedAdmin, None),
                Some(next) if next != current && !visited.contains(&next) => {
                    current = next;
                    advanced = true;
                    break;
                }
                Some(_) => return (Authority::MultisigControlled, Some(current)),
            }
        }
        if advanced {
            continue;
        }
        // Arbitrary contract admin without resolvable governance storage is conservatively
        // grouped as contract/multisig governance.
        return (Authority::MultisigControlled, Some(current));
    }
    (Authority::MultisigControlled, Some(current))
}

fn classify_chain_authority(
    snapshot: &Snapshot,
    root_kind: ResolvedKind,
    admin: Option<&str>,
    beacon_owner: Option<&str>,
    diamond_owner: Option<&str>,
    implementation: Option<&str>,
    impl_selectors: &BTreeSet<String>,
) -> (Option<Authority>, Option<String>) {
    match root_kind {
        ResolvedKind::Direct => (None, None),
        ResolvedKind::Eip1167Clone => (Some(Authority::ImmutableClone), None),
        ResolvedKind::Eip1967Uups | ResolvedKind::Eip1822Uups => {
            (Some(Authority::UupsSelfUpgradeable), None)
        }
        ResolvedKind::Eip1967Transparent => match admin {
            Some(addr) => {
                let (authority, controller) = classify_controller(snapshot, addr);
                (Some(authority), controller)
            }
            None => (Some(Authority::RenouncedAdmin), None),
        },
        ResolvedKind::Eip1967Beacon | ResolvedKind::Beacon => match beacon_owner {
            Some(addr) => {
                let (authority, controller) = classify_controller(snapshot, addr);
                (Some(authority), controller)
            }
            None => (Some(Authority::RenouncedAdmin), None),
        },
        ResolvedKind::Eip2535Diamond => match diamond_owner {
            Some(addr) => {
                let (authority, controller) = classify_controller(snapshot, addr);
                (Some(authority), controller)
            }
            None => (Some(Authority::RenouncedAdmin), None),
        },
        ResolvedKind::LegacySlot0 => {
            if impl_selectors.contains(SELECTOR_UPGRADE_TO) {
                (Some(Authority::UupsSelfUpgradeable), None)
            } else {
                let _ = implementation;
                (Some(Authority::RenouncedAdmin), None)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

fn sort_findings(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort();
    findings.dedup();
    findings
}

fn privileged_selector(selector: &str) -> bool {
    matches!(
        selector,
        SELECTOR_INITIALIZE | SELECTOR_UPGRADE_TO | SELECTOR_TRANSFER_OWNERSHIP
    ) || selector == selector_of("upgradeToAndCall(address,bytes)")
}

fn resolve_chain(snapshot: &Snapshot, start: &str) -> ChainReport {
    let start = normalize_address(start);
    let root_profile = classify_address(snapshot, &start);
    let root_kind = root_profile.kind;
    let root_admin = root_profile.admin.clone();
    let root_gate = root_profile.transparent_gate;

    let mut hops: Vec<Hop> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut current = start.clone();
    let mut proxy_depth = 0usize;
    let mut implementation: Option<String> = None;
    let mut facets: Vec<String> = Vec::new();
    let mut beacon_owner: Option<String> = None;
    let mut diamond_owner: Option<String> = None;
    let mut diamond_address: Option<String> = None;
    let mut is_diamond = false;

    loop {
        if !visited.insert(current.clone()) {
            findings.push(Finding {
                kind: FindingKind::ProxyCycle,
                severity: Severity::Critical,
                address: Some(current.clone()),
                detail: format!("delegatecall cycle re-enters {current}"),
            });
            break;
        }

        let profile = classify_address(snapshot, &current);

        match profile.kind {
            ResolvedKind::Direct => {
                let code = snapshot.code(&current);
                if code.is_empty() {
                    if !hops.is_empty() {
                        findings.push(Finding {
                            kind: FindingKind::EmptyOrEoaImplementation,
                            severity: Severity::High,
                            address: Some(current.clone()),
                            detail: "resolved implementation has empty code (EOA or zero address)"
                                .to_string(),
                        });
                        implementation = Some(current.clone());
                    }
                } else {
                    implementation = Some(current.clone());
                }
                hops.push(Hop {
                    address: current.clone(),
                    kind: ResolvedKind::Direct,
                    target: None,
                    admin: None,
                    facets: Vec::new(),
                    selectors: profile.own_selectors,
                });
                break;
            }
            ResolvedKind::Eip2535Diamond => {
                is_diamond = true;
                diamond_address = Some(current.clone());
                if proxy_depth >= MAX_HOPS {
                    findings.push(Finding {
                        kind: FindingKind::MaxHopsExceeded,
                        severity: Severity::High,
                        address: Some(current.clone()),
                        detail: format!("resolution exceeded MAX_HOPS={MAX_HOPS}"),
                    });
                    break;
                }
                let facet_list = profile.facets.clone();
                facets = facet_list.clone();
                hops.push(Hop {
                    address: current.clone(),
                    kind: ResolvedKind::Eip2535Diamond,
                    target: None,
                    admin: None,
                    facets: facet_list.clone(),
                    selectors: profile.own_selectors,
                });
                diamond_owner = resolve_getter_address(snapshot, &current, SELECTOR_OWNER)
                    .or_else(|| snapshot.slot_address(&current, SLOT_ZERO));
                if facet_list.is_empty() {
                    findings.push(Finding {
                        kind: FindingKind::EmptyOrEoaImplementation,
                        severity: Severity::High,
                        address: Some(current.clone()),
                        detail: "diamond exposes no facets in offline snapshot".to_string(),
                    });
                }
                break;
            }
            ResolvedKind::Eip1967Beacon => {
                if proxy_depth >= MAX_HOPS {
                    findings.push(Finding {
                        kind: FindingKind::MaxHopsExceeded,
                        severity: Severity::High,
                        address: Some(current.clone()),
                        detail: format!("resolution exceeded MAX_HOPS={MAX_HOPS}"),
                    });
                    break;
                }
                proxy_depth += 1;
                let beacon = profile.beacon.clone();
                hops.push(Hop {
                    address: current.clone(),
                    kind: ResolvedKind::Eip1967Beacon,
                    target: beacon.clone(),
                    admin: None,
                    facets: Vec::new(),
                    selectors: profile.own_selectors,
                });
                let Some(beacon_addr) = beacon else {
                    findings.push(Finding {
                        kind: FindingKind::EmptyOrEoaImplementation,
                        severity: Severity::High,
                        address: Some(current.clone()),
                        detail: "beacon slot is empty or zero".to_string(),
                    });
                    break;
                };
                if !visited.insert(beacon_addr.clone()) {
                    findings.push(Finding {
                        kind: FindingKind::ProxyCycle,
                        severity: Severity::Critical,
                        address: Some(beacon_addr.clone()),
                        detail: format!("beacon address re-enters {beacon_addr}"),
                    });
                    break;
                }
                let beacon_code = snapshot.code(&beacon_addr);
                if beacon_code.is_empty() {
                    findings.push(Finding {
                        kind: FindingKind::EmptyOrEoaImplementation,
                        severity: Severity::High,
                        address: Some(beacon_addr.clone()),
                        detail: "beacon has empty code (EOA or zero address)".to_string(),
                    });
                    hops.push(Hop {
                        address: beacon_addr,
                        kind: ResolvedKind::Beacon,
                        target: None,
                        admin: None,
                        facets: Vec::new(),
                        selectors: Vec::new(),
                    });
                    break;
                }
                if proxy_depth >= MAX_HOPS {
                    findings.push(Finding {
                        kind: FindingKind::MaxHopsExceeded,
                        severity: Severity::High,
                        address: Some(beacon_addr.clone()),
                        detail: format!("resolution exceeded MAX_HOPS={MAX_HOPS}"),
                    });
                    break;
                }
                proxy_depth += 1;
                let resolved_impl = resolve_beacon_implementation(snapshot, &beacon_addr);
                let owner = resolve_getter_address(snapshot, &beacon_addr, SELECTOR_OWNER);
                beacon_owner = owner.clone();
                hops.push(Hop {
                    address: beacon_addr.clone(),
                    kind: ResolvedKind::Beacon,
                    target: resolved_impl.clone(),
                    admin: owner,
                    facets: Vec::new(),
                    selectors: contract_selectors(beacon_code),
                });
                match resolved_impl {
                    Some(target) => {
                        current = target;
                        continue;
                    }
                    None => {
                        findings.push(Finding {
                            kind: FindingKind::EmptyOrEoaImplementation,
                            severity: Severity::High,
                            address: Some(beacon_addr),
                            detail: "beacon implementation getter returned empty or zero"
                                .to_string(),
                        });
                        break;
                    }
                }
            }
            proxy_kind => {
                if proxy_depth >= MAX_HOPS {
                    findings.push(Finding {
                        kind: FindingKind::MaxHopsExceeded,
                        severity: Severity::High,
                        address: Some(current.clone()),
                        detail: format!("resolution exceeded MAX_HOPS={MAX_HOPS}"),
                    });
                    break;
                }
                proxy_depth += 1;
                let target = profile.target.clone();
                hops.push(Hop {
                    address: current.clone(),
                    kind: proxy_kind,
                    target: target.clone(),
                    admin: profile.admin.clone(),
                    facets: Vec::new(),
                    selectors: profile.own_selectors,
                });
                match target {
                    Some(next) => {
                        current = next;
                        continue;
                    }
                    None => {
                        findings.push(Finding {
                            kind: FindingKind::EmptyOrEoaImplementation,
                            severity: Severity::High,
                            address: Some(current.clone()),
                            detail: "proxy implementation slot is empty or zero".to_string(),
                        });
                        break;
                    }
                }
            }
        }
    }

    // Compute implementation selector surface.
    let mut implementation_selectors: BTreeSet<String> = BTreeSet::new();
    if is_diamond {
        let mut selector_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for facet in &facets {
            if diamond_address.as_deref() == Some(facet.as_str()) || visited.contains(facet) {
                findings.push(Finding {
                    kind: FindingKind::ProxyCycle,
                    severity: Severity::Critical,
                    address: Some(facet.clone()),
                    detail: format!("diamond facet re-enters {facet}"),
                });
                continue;
            }
            let code = snapshot.code(facet);
            if code.is_empty() {
                findings.push(Finding {
                    kind: FindingKind::EmptyOrEoaImplementation,
                    severity: Severity::High,
                    address: Some(facet.clone()),
                    detail: "diamond facet has empty code (EOA or zero address)".to_string(),
                });
                continue;
            }
            let facet_selectors = contract_selectors(code);
            for selector in &facet_selectors {
                implementation_selectors.insert(selector.clone());
                selector_owners
                    .entry(selector.clone())
                    .or_default()
                    .insert(facet.clone());
            }
            let selector_set: BTreeSet<String> = facet_selectors.iter().cloned().collect();
            if is_uninitialized_uups_implementation(snapshot, facet, code, &selector_set) {
                findings.push(Finding {
                    kind: FindingKind::UninitializedUupsImplementation,
                    severity: Severity::Critical,
                    address: Some(facet.clone()),
                    detail: format!(
                        "facet exposes initialize {SELECTOR_INITIALIZE} and upgradeTo {SELECTOR_UPGRADE_TO} with zero initializer storage and no initializer access guard"
                    ),
                });
            }
        }
        for (selector, owners) in &selector_owners {
            if owners.len() > 1 {
                let owner_list: Vec<&str> = owners.iter().map(String::as_str).collect();
                findings.push(Finding {
                    kind: FindingKind::SelectorClash,
                    severity: Severity::Critical,
                    address: hops.first().map(|h| h.address.clone()),
                    detail: format!(
                        "selector {selector} exported by multiple diamond facets: {}",
                        owner_list.join(", ")
                    ),
                });
            }
        }
    } else if let Some(impl_addr) = &implementation {
        let code = snapshot.code(impl_addr);
        if !code.is_empty() {
            let selectors = contract_selectors(code);
            let selector_set: BTreeSet<String> = selectors.iter().cloned().collect();
            implementation_selectors.extend(selectors.iter().cloned());
            if is_uninitialized_uups_implementation(snapshot, impl_addr, code, &selector_set) {
                findings.push(Finding {
                    kind: FindingKind::UninitializedUupsImplementation,
                    severity: Severity::Critical,
                    address: Some(impl_addr.clone()),
                    detail: format!(
                        "implementation exposes initialize {SELECTOR_INITIALIZE} and upgradeTo {SELECTOR_UPGRADE_TO} with zero initializer storage and no initializer access guard"
                    ),
                });
            }
        }
    }

    // Selector-clash detection per proxy hop against the implementation surface.
    for hop in &hops {
        if hop.kind == ResolvedKind::Direct
            || hop.kind == ResolvedKind::Beacon
            || hop.kind == ResolvedKind::Eip2535Diamond
        {
            continue;
        }
        let transparent_separated = hop.kind == ResolvedKind::Eip1967Transparent
            && (hop.address == start && root_gate
                || transparent_admin_gate(snapshot.code(&hop.address)));
        if transparent_separated {
            findings.push(Finding {
                kind: FindingKind::TransparentAdminSeparated,
                severity: Severity::Info,
                address: Some(hop.address.clone()),
                detail: "CALLER == admin gate cleanly separates admin actions from user delegation"
                    .to_string(),
            });
            continue;
        }
        if hop.kind == ResolvedKind::Eip1967Transparent {
            findings.push(Finding {
                kind: FindingKind::TransparentAdminNotSeparated,
                severity: Severity::High,
                address: Some(hop.address.clone()),
                detail: "transparent proxy dispatches admin selectors without CALLER == admin gate"
                    .to_string(),
            });
        }
        if hop.selectors.is_empty() {
            continue;
        }
        let overlaps: Vec<&String> = hop
            .selectors
            .iter()
            .filter(|s| implementation_selectors.contains(*s))
            .collect();
        if !overlaps.is_empty() {
            let clash_selectors: Vec<String> = overlaps.iter().map(|s| (*s).clone()).collect();
            let critical = clash_selectors.iter().any(|s| privileged_selector(s));
            findings.push(Finding {
                kind: FindingKind::SelectorClash,
                severity: if critical {
                    Severity::Critical
                } else {
                    Severity::High
                },
                address: Some(hop.address.clone()),
                detail: format!(
                    "proxy-dispatched selectors collide with implementation: {}",
                    clash_selectors.join(", ")
                ),
            });
        }
    }

    // For diamond, also check diamond own selectors vs facets.
    if is_diamond {
        for hop in &hops {
            if hop.kind != ResolvedKind::Eip2535Diamond || hop.selectors.is_empty() {
                continue;
            }
            let overlaps: Vec<String> = hop
                .selectors
                .iter()
                .filter(|s| implementation_selectors.contains(*s))
                .cloned()
                .collect();
            if !overlaps.is_empty() {
                findings.push(Finding {
                    kind: FindingKind::SelectorClash,
                    severity: Severity::Critical,
                    address: Some(hop.address.clone()),
                    detail: format!(
                        "diamond-dispatched selectors collide with facets: {}",
                        overlaps.join(", ")
                    ),
                });
            }
        }
    }

    // Effective merged selector surface.
    let mut effective: BTreeSet<String> = implementation_selectors.iter().cloned().collect();
    for hop in &hops {
        if matches!(
            hop.kind,
            ResolvedKind::Direct | ResolvedKind::Beacon | ResolvedKind::Eip1167Clone
        ) {
            continue;
        }
        effective.extend(hop.selectors.iter().cloned());
    }

    let implementation_sorted: Vec<String> = implementation_selectors.iter().cloned().collect();
    let effective_sorted: Vec<String> = effective.into_iter().collect();
    let finding_list = sort_findings(findings);

    // An EIP-1167 clone pointing directly at a non-upgradeable implementation is immutable;
    // a clone that wraps an upgradeable proxy inherits that proxy's governance authority.
    let effective_kind = if root_kind == ResolvedKind::Eip1167Clone {
        hops.iter()
            .skip(1)
            .map(|h| h.kind)
            .find(|kind| {
                matches!(
                    kind,
                    ResolvedKind::Eip1967Transparent
                        | ResolvedKind::Eip1967Uups
                        | ResolvedKind::Eip1822Uups
                        | ResolvedKind::Eip1967Beacon
                        | ResolvedKind::Eip2535Diamond
                        | ResolvedKind::LegacySlot0
                )
            })
            .unwrap_or(ResolvedKind::Eip1167Clone)
    } else {
        root_kind
    };
    let provenance_admin = if effective_kind == ResolvedKind::Eip1967Transparent {
        let from_hop = hops
            .iter()
            .find(|h| h.kind == ResolvedKind::Eip1967Transparent)
            .and_then(|h| h.admin.clone());
        from_hop.or_else(|| root_admin.clone())
    } else if effective_kind != root_kind {
        hops.iter()
            .find(|h| h.kind == effective_kind)
            .and_then(|h| h.admin.clone())
    } else {
        None
    };
    let (authority, authority_controller) = classify_chain_authority(
        snapshot,
        effective_kind,
        provenance_admin.as_deref(),
        beacon_owner.as_deref(),
        diamond_owner.as_deref(),
        implementation.as_deref(),
        &implementation_selectors,
    );

    ChainReport {
        start,
        root_kind,
        hops,
        implementation,
        facets,
        implementation_selectors: implementation_sorted,
        effective_selectors: effective_sorted,
        authority,
        authority_controller,
        findings: finding_list,
    }
}

fn resolve_snapshot(snapshot: &Snapshot) -> ResearchReport {
    let mut starts: BTreeSet<String> = snapshot.code.keys().cloned().collect();
    starts.extend(snapshot.diamond_facets.keys().cloned());
    let chains: Vec<ChainReport> = starts
        .iter()
        .map(|start| resolve_chain(snapshot, start))
        .collect();
    let findings: Vec<Finding> = sort_findings(
        chains
            .iter()
            .flat_map(|chain| chain.findings.iter().cloned())
            .collect(),
    );
    ResearchReport {
        schema: "evm-atlas.proxy-resolution-research.v1",
        snapshot_contracts: snapshot.code.len(),
        chains,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Deterministic JSON / DOT emission
// ---------------------------------------------------------------------------

fn to_json(report: &ResearchReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

fn dot_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn to_dot(report: &ResearchReport) -> String {
    let mut nodes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut edges: BTreeSet<(String, String, String)> = BTreeSet::new();

    for chain in &report.chains {
        nodes
            .entry(chain.start.clone())
            .or_default()
            .insert(chain.root_kind.as_str().to_string());
        for finding in &chain.findings {
            if let Some(address) = &finding.address {
                nodes.entry(address.clone()).or_default().insert(format!(
                    "finding:{}:{}",
                    finding.kind.as_str(),
                    finding.severity.as_str()
                ));
            }
        }
        for hop in &chain.hops {
            nodes
                .entry(hop.address.clone())
                .or_default()
                .insert(hop.kind.as_str().to_string());
            if let Some(target) = &hop.target {
                nodes
                    .entry(target.clone())
                    .or_default()
                    .insert("target".to_string());
                edges.insert((
                    hop.address.clone(),
                    target.clone(),
                    hop.kind.as_str().to_string(),
                ));
            }
            if let Some(admin) = &hop.admin {
                nodes
                    .entry(admin.clone())
                    .or_default()
                    .insert("admin_or_owner".to_string());
                edges.insert((
                    hop.address.clone(),
                    admin.clone(),
                    "admin_or_owner".to_string(),
                ));
            }
            for facet in &hop.facets {
                nodes
                    .entry(facet.clone())
                    .or_default()
                    .insert("diamond_facet".to_string());
                edges.insert((hop.address.clone(), facet.clone(), "facet".to_string()));
            }
        }
        if let Some(controller) = &chain.authority_controller {
            nodes
                .entry(controller.clone())
                .or_default()
                .insert("authority_controller".to_string());
            let label = chain
                .authority
                .map(|a| format!("authority:{}", a.as_str()))
                .unwrap_or_else(|| "authority:unknown".to_string());
            edges.insert((chain.start.clone(), controller.clone(), label));
        }
        for facet in &chain.facets {
            nodes
                .entry(facet.clone())
                .or_default()
                .insert("diamond_facet".to_string());
        }
    }

    let mut out = String::new();
    out.push_str("digraph proxy_resolution {\n");
    out.push_str("  rankdir=LR;\n");
    out.push_str("  node [shape=box];\n");
    for (address, kinds) in &nodes {
        let kind_list: Vec<&str> = kinds.iter().map(String::as_str).collect();
        let label = format!("{address}\\n{}", kind_list.join(","));
        out.push_str(&format!(
            "  \"{}\" [label=\"{}\"];\n",
            dot_escape(address),
            dot_escape(&label)
        ));
    }
    for (from, to, label) in &edges {
        out.push_str(&format!(
            "  \"{}\" -> \"{}\" [label=\"{}\"];\n",
            dot_escape(from),
            dot_escape(to),
            dot_escape(label)
        ));
    }
    out.push_str("}\n");
    out
}

// ---------------------------------------------------------------------------
// Synthetic bytecode builders for offline tests
// ---------------------------------------------------------------------------

const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const PUSH4: u8 = 0x63;
const EQ: u8 = 0x14;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const STOP: u8 = 0x00;
const REVERT: u8 = 0xfd;
const CALLER: u8 = 0x33;
const SLOAD: u8 = 0x54;
const POP: u8 = 0x50;
const PUSH0: u8 = 0x5f;

fn push1(value: u8) -> Vec<u8> {
    vec![PUSH1, value]
}

fn push2(value: u16) -> Vec<u8> {
    vec![PUSH2, (value >> 8) as u8, value as u8]
}

fn push4(selector: &str) -> Vec<u8> {
    let bytes = selector_bytes(selector);
    vec![PUSH4, bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn push32_slot(slot: &str) -> Vec<u8> {
    let normalized = normalize_slot(slot);
    let bytes = hex::decode(normalized.trim_start_matches("0x")).unwrap_or_else(|_| vec![0u8; 32]);
    let mut out = vec![0x7f];
    if bytes.len() == 32 {
        out.extend_from_slice(&bytes);
    } else {
        out.extend_from_slice(&[0u8; 32]);
    }
    out
}

/// Build a Solidity-style dispatcher at `base_pc` with one entry per `(selector, body)`.
/// The builder appends a `JUMPDEST` before each body automatically.
fn build_dispatcher(base_pc: usize, entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    // Header: CALLDATASIZE PUSH1 4 LT PUSH2 <revert> JUMPI PUSH0 CALLDATALOAD PUSH1 0xe0 SHR
    let header_len = 4 + 3 + 1 + 5;
    let block_len = 11; // DUP1 PUSH4 <sel> EQ PUSH2 <body> JUMPI
    let revert_rel = header_len + entries.len() * block_len;
    let revert_pc = base_pc + revert_rel;
    let bodies_rel_start = revert_rel + 4; // JUMPDEST PUSH0 PUSH0 REVERT

    let mut code = Vec::new();
    code.extend_from_slice(&[0x36, PUSH1, 0x04, 0x10]);
    code.extend_from_slice(&push2(revert_pc as u16));
    code.push(JUMPI);
    code.extend_from_slice(&[PUSH0, 0x35, PUSH1, 0xe0, 0x1c]);

    let mut body_cursor = bodies_rel_start;
    for (selector, body) in entries {
        let body_pc = base_pc + body_cursor;
        code.push(0x80); // DUP1
        code.extend_from_slice(&push4(selector));
        code.push(EQ);
        code.extend_from_slice(&push2(body_pc as u16));
        code.push(JUMPI);
        body_cursor += 1 + body.len();
    }

    code.push(JUMPDEST);
    code.extend_from_slice(&[PUSH0, PUSH0, REVERT]);

    for (_, body) in entries {
        code.push(JUMPDEST);
        code.extend_from_slice(body);
    }
    code
}

fn dispatcher_contract(selectors: &[&str]) -> Vec<u8> {
    let entries: Vec<(&str, Vec<u8>)> = selectors.iter().map(|sel| (*sel, vec![STOP])).collect();
    build_dispatcher(0, &entries)
}

fn getter_body(slot: u8) -> Vec<u8> {
    // PUSH1 slot; SLOAD; POP; STOP
    vec![PUSH1, slot, SLOAD, POP, STOP]
}

fn guarded_initialize_body(slot: u8) -> Vec<u8> {
    // PUSH1 slot; SLOAD; ISZERO; PUSH1 0x08; JUMPI; REVERT; JUMPDEST; STOP
    vec![
        PUSH1, slot, SLOAD, 0x15, PUSH1, 0x08, JUMPI, REVERT, JUMPDEST, STOP,
    ]
}

fn erc20_dispatcher() -> Vec<u8> {
    dispatcher_contract(&[
        selector_of("totalSupply()").as_str(),
        selector_of("balanceOf(address)").as_str(),
        selector_of("transfer(address,uint256)").as_str(),
    ])
}

fn eip1167_clone(target: &str) -> Vec<u8> {
    let mut out = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    out.extend_from_slice(&parse_address_bytes(target));
    out.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    out
}

fn standard_slot_proxy(slot: &str) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(&push32_slot(slot));
    code.extend_from_slice(&[SLOAD, POP, PUSH0, PUSH0, 0xf4, STOP]);
    code
}

fn transparent_proxy_with_admin(admin_only_selectors: &[&str]) -> Vec<u8> {
    // Prefix gate: PUSH32 admin_slot; SLOAD; CALLER; EQ; PUSH2 admin_path; JUMPI
    // Non-admin path: read EIP-1967 impl slot, then DELEGATECALL forwarding (fallthrough).
    // Admin path: selector dispatcher.
    let mut code = Vec::new();
    code.extend_from_slice(&push32_slot(EIP1967_ADMIN_SLOT));
    code.push(SLOAD);
    code.push(CALLER);
    code.push(EQ);
    let jump_target_offset = code.len() + 1;
    code.extend_from_slice(&push2(0));
    code.push(JUMPI);

    let mut forward = push32_slot(EIP1967_IMPL_SLOT);
    forward.extend_from_slice(&[SLOAD, POP, PUSH0, PUSH0, PUSH0, PUSH0, 0xf4, STOP]);
    let admin_base = code.len() + forward.len();
    code.extend_from_slice(&forward);
    code[jump_target_offset..jump_target_offset + 2]
        .copy_from_slice(&(admin_base as u16).to_be_bytes());
    assert_eq!(code.len(), admin_base);

    let entries: Vec<(&str, Vec<u8>)> = admin_only_selectors
        .iter()
        .map(|sel| (*sel, vec![STOP]))
        .collect();
    let admin_code = build_dispatcher(admin_base, &entries);
    code.extend_from_slice(&admin_code);
    code
}

fn proxy_with_clashing_selector(selector: &str) -> Vec<u8> {
    // Dispatcher exposing `selector`, whose body touches the EIP-1967 impl slot and performs
    // DELEGATECALL so detect_proxy classifies it as an EIP-1967 proxy.
    let body = {
        let mut b = push32_slot(EIP1967_IMPL_SLOT);
        b.extend_from_slice(&[SLOAD, POP, PUSH0, PUSH0, 0xf4, STOP]);
        b
    };
    build_dispatcher(0, &[(selector, body)])
}

fn diamond_proxy_bytecode() -> Vec<u8> {
    let facets_selector = selector_of("facets()");
    let mut code = Vec::new();
    code.extend_from_slice(&push4(&facets_selector));
    code.extend_from_slice(&[POP, PUSH0, PUSH0, PUSH0, PUSH0, 0xf4, STOP]);
    code
}

fn beacon_bytecode() -> Vec<u8> {
    let impl_sel = SELECTOR_IMPLEMENTATION.to_string();
    let owner_sel = SELECTOR_OWNER.to_string();
    build_dispatcher(
        0,
        &[(&impl_sel, getter_body(0)), (&owner_sel, getter_body(1))],
    )
}

fn timelock_bytecode() -> Vec<u8> {
    dispatcher_contract(&[selector_of("execute(address,uint256,bytes)").as_str()])
}

fn multisig_bytecode() -> Vec<u8> {
    dispatcher_contract(&[
        selector_of("getThreshold()").as_str(),
        selector_of("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)").as_str(),
    ])
}

fn chain_of_proxies(count: usize, impl_addr: &str) -> (Snapshot, Vec<String>) {
    let mut snapshot = Snapshot::default();
    let mut proxies = Vec::new();
    for i in 0..count {
        proxies.push(test_addr(10_000 + i as u64));
    }
    snapshot.insert_code(impl_addr, erc20_dispatcher());
    let last_target = impl_addr.to_string();
    // Build proxies backwards so each proxy points at the next one.
    for i in (0..count).rev() {
        let addr = proxies[i].clone();
        let target = if i + 1 < count {
            proxies[i + 1].clone()
        } else {
            last_target.clone()
        };
        snapshot.insert_code(&addr, standard_slot_proxy(EIP1967_IMPL_SLOT));
        snapshot.set_slot_address(&addr, EIP1967_IMPL_SLOT, &target);
    }
    (snapshot, proxies)
}

fn test_addr(n: u64) -> String {
    format!("0x{n:040x}")
}

fn chain_by_start<'a>(report: &'a ResearchReport, start: &str) -> &'a ChainReport {
    let normalized = normalize_address(start);
    report
        .chains
        .iter()
        .find(|c| c.start == normalized)
        .unwrap_or_else(|| panic!("missing chain for {normalized}"))
}

fn has_finding(chain: &ChainReport, kind: FindingKind) -> bool {
    chain.findings.iter().any(|f| f.kind == kind)
}

// ---------------------------------------------------------------------------
// Tests (>= 14 offline cases)
// ---------------------------------------------------------------------------

#[test]
fn eip1167_clone_recovers_erc20_selectors_and_immutable_authority() {
    let clone = test_addr(1);
    let implementation = test_addr(2);
    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&clone, eip1167_clone(&implementation));
    snapshot.insert_code(&implementation, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &clone);
    assert_eq!(chain.root_kind, ResolvedKind::Eip1167Clone);
    assert_eq!(
        chain.implementation.as_deref(),
        Some(implementation.as_str())
    );
    assert_eq!(chain.authority, Some(Authority::ImmutableClone));
    assert_eq!(chain.authority_controller, None);
    assert_eq!(chain.implementation_selectors.len(), 3);
    assert!(
        chain
            .implementation_selectors
            .contains(&selector_of("transfer(address,uint256)"))
    );
    assert_eq!(chain.effective_selectors, chain.implementation_selectors);
    assert!(chain.findings.is_empty());
}

#[test]
fn beacon_two_hop_eoa_owner_is_eoa_controlled() {
    let proxy = test_addr(10);
    let beacon = test_addr(11);
    let implementation = test_addr(12);
    let owner = test_addr(13);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_BEACON_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_BEACON_SLOT, &beacon);
    snapshot.insert_code(&beacon, beacon_bytecode());
    snapshot.set_slot_address(&beacon, &slot_hex(0), &implementation);
    snapshot.set_slot_address(&beacon, &slot_hex(1), &owner);
    snapshot.insert_code(&implementation, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.root_kind, ResolvedKind::Eip1967Beacon);
    assert_eq!(chain.hops.len(), 3);
    assert_eq!(chain.hops[0].kind, ResolvedKind::Eip1967Beacon);
    assert_eq!(chain.hops[1].kind, ResolvedKind::Beacon);
    assert_eq!(chain.hops[1].address, beacon);
    assert_eq!(
        chain.implementation.as_deref(),
        Some(implementation.as_str())
    );
    assert_eq!(chain.authority, Some(Authority::EoaControlled));
    assert_eq!(chain.authority_controller.as_deref(), Some(owner.as_str()));
    assert_eq!(chain.effective_selectors.len(), 3);
}

#[test]
fn beacon_two_hop_timelock_owner_is_timelock_governed() {
    let proxy = test_addr(20);
    let beacon = test_addr(21);
    let implementation = test_addr(22);
    let timelock = test_addr(23);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_BEACON_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_BEACON_SLOT, &beacon);
    snapshot.insert_code(&beacon, beacon_bytecode());
    snapshot.set_slot_address(&beacon, &slot_hex(0), &implementation);
    snapshot.set_slot_address(&beacon, &slot_hex(1), &timelock);
    snapshot.insert_code(&timelock, timelock_bytecode());
    snapshot.insert_code(&implementation, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.authority, Some(Authority::TimelockGoverned));
    assert_eq!(
        chain.authority_controller.as_deref(),
        Some(timelock.as_str())
    );
    assert!(!has_finding(&chain, FindingKind::SelectorClash));
}

#[test]
fn transparent_proxy_proxy_admin_timelock_chain_is_timelock_governed() {
    let proxy = test_addr(30);
    let proxy_admin = test_addr(31);
    let timelock = test_addr(32);
    let implementation = test_addr(33);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(
        &proxy,
        transparent_proxy_with_admin(&[SELECTOR_UPGRADE_TO, "0x4f1ef286"]),
    );
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.set_slot_address(&proxy, EIP1967_ADMIN_SLOT, &proxy_admin);
    snapshot.insert_code(
        &proxy_admin,
        dispatcher_contract(&[SELECTOR_OWNER, SELECTOR_UPGRADE_TO]),
    );
    snapshot.insert_code(&timelock, timelock_bytecode());
    snapshot.insert_code(&implementation, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.root_kind, ResolvedKind::Eip1967Transparent);
    assert_eq!(
        chain.implementation.as_deref(),
        Some(implementation.as_str())
    );
    // The ProxyAdmin contract itself is inspected for governance markers; without timelock
    // markers it is classified as contract/multisig governed.
    assert_eq!(chain.authority, Some(Authority::MultisigControlled));
    assert_eq!(
        chain.authority_controller.as_deref(),
        Some(proxy_admin.as_str())
    );
    assert!(has_finding(&chain, FindingKind::TransparentAdminSeparated));
    assert!(!has_finding(&chain, FindingKind::SelectorClash));

    // Now make the admin itself a timelock contract to exercise TimelockGoverned.
    snapshot.insert_code(&proxy_admin, timelock_bytecode());
    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.authority, Some(Authority::TimelockGoverned));
    assert_eq!(
        chain.authority_controller.as_deref(),
        Some(proxy_admin.as_str())
    );
}

#[test]
fn transparent_proxy_admin_owner_gate_certified_with_clashing_admin_selector() {
    let proxy = test_addr(40);
    let admin = test_addr(41);
    let implementation = test_addr(42);
    let clash_selector = SELECTOR_UPGRADE_TO;

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, transparent_proxy_with_admin(&[clash_selector]));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.set_slot_address(&proxy, EIP1967_ADMIN_SLOT, &admin);
    let mut impl_code = build_dispatcher(
        0,
        &[
            (clash_selector, vec![STOP]),
            (selector_of("totalSupply()").as_str(), vec![STOP]),
        ],
    );
    impl_code.extend_from_slice(&[JUMPDEST, STOP]);
    snapshot.insert_code(&implementation, impl_code);

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.root_kind, ResolvedKind::Eip1967Transparent);
    assert!(has_finding(&chain, FindingKind::TransparentAdminSeparated));
    assert!(
        !has_finding(&chain, FindingKind::SelectorClash),
        "admin-gated transparent selector must not be flagged as a selector clash"
    );
    assert_eq!(chain.authority, Some(Authority::EoaControlled));
}

#[test]
fn non_transparent_proxy_selector_clash_is_flagged() {
    let proxy = test_addr(50);
    let implementation = test_addr(51);
    let clash = selector_of("totalSupply()");

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, proxy_with_clashing_selector(&clash));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.insert_code(&implementation, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.root_kind, ResolvedKind::Eip1967Uups);
    let clash_finding = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::SelectorClash)
        .expect("expected selector clash finding");
    assert_eq!(clash_finding.severity, Severity::High);
    assert!(clash_finding.detail.contains(&clash));
    assert!(chain.effective_selectors.contains(&clash));
}

#[test]
fn privileged_proxy_selector_clash_is_critical() {
    let proxy = test_addr(55);
    let implementation = test_addr(56);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(
        &proxy,
        proxy_with_clashing_selector(SELECTOR_TRANSFER_OWNERSHIP),
    );
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    let mut impl_code = build_dispatcher(0, &[(SELECTOR_TRANSFER_OWNERSHIP, vec![STOP])]);
    impl_code.extend_from_slice(&[JUMPDEST, STOP]);
    snapshot.insert_code(&implementation, impl_code);

    let chain = resolve_chain(&snapshot, &proxy);
    let clash_finding = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::SelectorClash)
        .expect("expected selector clash finding");
    assert_eq!(clash_finding.severity, Severity::Critical);
}

#[test]
fn diamond_multi_facet_selector_clash_is_critical() {
    let diamond = test_addr(60);
    let facet_a = test_addr(61);
    let facet_b = test_addr(62);
    let selector = selector_of("transfer(address,uint256)");
    let other = selector_of("balanceOf(address)");

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&diamond, diamond_proxy_bytecode());
    snapshot.set_diamond_facets(&diamond, &[facet_a.clone(), facet_b.clone()]);
    snapshot.insert_code(
        &facet_a,
        dispatcher_contract(&[selector.as_str(), other.as_str()]),
    );
    snapshot.insert_code(
        &facet_b,
        dispatcher_contract(&[selector.as_str(), selector_of("totalSupply()").as_str()]),
    );
    snapshot.set_slot_address(&diamond, SLOT_ZERO, &test_addr(63));

    let chain = resolve_chain(&snapshot, &diamond);
    assert_eq!(chain.root_kind, ResolvedKind::Eip2535Diamond);
    assert_eq!(chain.facets.len(), 2);
    assert_eq!(chain.authority, Some(Authority::EoaControlled));
    assert!(chain.implementation.is_none());
    let clash_finding = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::SelectorClash)
        .expect("expected diamond facet selector clash");
    assert_eq!(clash_finding.severity, Severity::Critical);
    assert!(clash_finding.detail.contains(&selector));
    assert!(chain.effective_selectors.contains(&selector));
}

#[test]
fn proxy_cycle_a_to_b_to_a_is_detected() {
    let a = test_addr(70);
    let b = test_addr(71);
    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&a, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&a, EIP1967_IMPL_SLOT, &b);
    snapshot.insert_code(&b, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&b, EIP1967_IMPL_SLOT, &a);

    let chain = resolve_chain(&snapshot, &a);
    assert!(has_finding(&chain, FindingKind::ProxyCycle));
    assert_eq!(
        chain
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::ProxyCycle)
            .map(|f| f.severity),
        Some(Severity::Critical)
    );
    assert!(chain.hops.len() <= MAX_HOPS);
    assert_eq!(chain.implementation, None);
}

#[test]
fn proxy_self_cycle_a_to_a_is_detected() {
    let a = test_addr(75);
    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&a, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&a, EIP1967_IMPL_SLOT, &a);

    let chain = resolve_chain(&snapshot, &a);
    assert!(has_finding(&chain, FindingKind::ProxyCycle));
    assert_eq!(chain.hops.len(), 1);
    assert_eq!(chain.hops[0].target.as_deref(), Some(a.as_str()));
}

#[test]
fn empty_and_eoa_implementations_are_flagged() {
    let zero_proxy = test_addr(80);
    let eoa_proxy = test_addr(81);
    let eoa_target = test_addr(82);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&zero_proxy, standard_slot_proxy(EIP1967_IMPL_SLOT));
    // Leave impl slot unset/zero.
    snapshot.insert_code(&eoa_proxy, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&eoa_proxy, EIP1967_IMPL_SLOT, &eoa_target);
    // eoa_target intentionally absent from snapshot.code.

    let chain_zero = resolve_chain(&snapshot, &zero_proxy);
    assert!(has_finding(
        &chain_zero,
        FindingKind::EmptyOrEoaImplementation
    ));
    assert_eq!(chain_zero.findings[0].severity, Severity::High);

    let chain_eoa = resolve_chain(&snapshot, &eoa_proxy);
    assert!(has_finding(
        &chain_eoa,
        FindingKind::EmptyOrEoaImplementation
    ));
    assert_eq!(
        chain_eoa.implementation.as_deref(),
        Some(eoa_target.as_str())
    );
    assert!(chain_eoa.effective_selectors.is_empty());
}

#[test]
fn uninitialized_uups_implementation_is_detected() {
    let proxy = test_addr(90);
    let implementation = test_addr(91);

    let body_upgrade = vec![PUSH0, PUSH0, PUSH0, PUSH0, 0xf4, STOP];
    let mut impl_code = build_dispatcher(
        0,
        &[
            (SELECTOR_INITIALIZE, vec![STOP]),
            (SELECTOR_UPGRADE_TO, body_upgrade),
        ],
    );
    impl_code.extend_from_slice(&[JUMPDEST, STOP]);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.insert_code(&implementation, impl_code);

    let chain = resolve_chain(&snapshot, &proxy);
    let finding = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::UninitializedUupsImplementation)
        .expect("expected uninitialized UUPS finding");
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.address.as_deref(), Some(implementation.as_str()));
}

#[test]
fn guarded_initialize_uups_implementation_is_not_flagged() {
    let proxy = test_addr(95);
    let implementation = test_addr(96);
    let body_upgrade = vec![PUSH0, PUSH0, PUSH0, PUSH0, 0xf4, STOP];

    let mut impl_code = build_dispatcher(
        0,
        &[
            (SELECTOR_INITIALIZE, guarded_initialize_body(0)),
            (SELECTOR_UPGRADE_TO, body_upgrade),
        ],
    );
    impl_code.extend_from_slice(&[JUMPDEST, STOP]);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.insert_code(&implementation, impl_code);
    // `_disableInitializers()` leaves the implementation's initialized slot at 255.
    let mut initialized = [0u8; 32];
    initialized[31] = 0xff;
    snapshot.set_storage_word(&implementation, &slot_hex(0), initialized);

    let chain = resolve_chain(&snapshot, &proxy);
    assert!(!has_finding(
        &chain,
        FindingKind::UninitializedUupsImplementation
    ));
}

#[test]
fn deep_twelve_hop_chain_hits_max_hops_without_panic() {
    let implementation = test_addr(100);
    let (snapshot, proxies) = chain_of_proxies(12, &implementation);

    let chain = resolve_chain(&snapshot, &proxies[0]);
    assert!(has_finding(&chain, FindingKind::MaxHopsExceeded));
    assert_eq!(chain.hops.len(), MAX_HOPS);
    assert_eq!(chain.implementation, None);
    let finding = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::MaxHopsExceeded)
        .unwrap();
    assert!(finding.detail.contains("MAX_HOPS=8"));
}

#[test]
fn eight_hop_chain_is_resolved_within_cap() {
    let implementation = test_addr(150);
    let (snapshot, proxies) = chain_of_proxies(8, &implementation);

    let chain = resolve_chain(&snapshot, &proxies[0]);
    assert!(!has_finding(&chain, FindingKind::MaxHopsExceeded));
    assert_eq!(chain.hops.len(), 9); // 8 proxies + direct implementation node
    assert_eq!(
        chain.implementation.as_deref(),
        Some(implementation.as_str())
    );
    assert_eq!(chain.effective_selectors.len(), 3);
}

#[test]
fn non_proxy_direct_contract_has_no_authority_or_findings() {
    let direct = test_addr(160);
    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&direct, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &direct);
    assert_eq!(chain.root_kind, ResolvedKind::Direct);
    assert_eq!(chain.hops.len(), 1);
    assert_eq!(chain.implementation.as_deref(), Some(direct.as_str()));
    assert_eq!(chain.authority, None);
    assert_eq!(chain.implementation_selectors.len(), 3);
    assert!(chain.findings.is_empty());
}

#[test]
fn eip1822_and_legacy_slot_zero_proxies_resolve() {
    let impl_addr = test_addr(170);
    let eip1822 = test_addr(171);
    let legacy = test_addr(172);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&impl_addr, erc20_dispatcher());

    snapshot.insert_code(&eip1822, standard_slot_proxy(EIP1822_PROXIABLE_SLOT));
    snapshot.set_slot_address(&eip1822, EIP1822_PROXIABLE_SLOT, &impl_addr);

    let legacy_code = {
        let mut c = push1(0x00);
        c.extend_from_slice(&[SLOAD, POP, PUSH0, PUSH0, 0xf4, STOP]);
        c
    };
    snapshot.insert_code(&legacy, legacy_code);
    snapshot.set_slot_address(&legacy, SLOT_ZERO, &impl_addr);

    let chain_1822 = resolve_chain(&snapshot, &eip1822);
    assert_eq!(chain_1822.root_kind, ResolvedKind::Eip1822Uups);
    assert_eq!(chain_1822.authority, Some(Authority::UupsSelfUpgradeable));
    assert_eq!(
        chain_1822.implementation.as_deref(),
        Some(impl_addr.as_str())
    );

    let chain_legacy = resolve_chain(&snapshot, &legacy);
    assert_eq!(chain_legacy.root_kind, ResolvedKind::LegacySlot0);
    assert_eq!(
        chain_legacy.implementation.as_deref(),
        Some(impl_addr.as_str())
    );
    assert_eq!(chain_legacy.implementation_selectors.len(), 3);
}

#[test]
fn renounced_admin_transparent_proxy_is_renounced() {
    let proxy = test_addr(180);
    let implementation = test_addr(181);
    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, transparent_proxy_with_admin(&[]));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    // Admin slot left zero; gate still present so proxy stays transparent.
    snapshot.insert_code(&implementation, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.root_kind, ResolvedKind::Eip1967Transparent);
    assert_eq!(chain.authority, Some(Authority::RenouncedAdmin));
    assert_eq!(chain.authority_controller, None);
}

#[test]
fn multisig_controller_classified() {
    let proxy = test_addr(190);
    let multisig = test_addr(191);
    let implementation = test_addr(192);
    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, transparent_proxy_with_admin(&[]));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.set_slot_address(&proxy, EIP1967_ADMIN_SLOT, &multisig);
    snapshot.insert_code(&multisig, multisig_bytecode());
    snapshot.insert_code(&implementation, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.authority, Some(Authority::MultisigControlled));
    assert_eq!(
        chain.authority_controller.as_deref(),
        Some(multisig.as_str())
    );
}

#[test]
fn empty_snapshot_resolves_cleanly_without_findings_or_panic() {
    let snapshot = Snapshot::default();
    let report = resolve_snapshot(&snapshot);
    assert!(report.chains.is_empty());
    assert!(report.findings.is_empty());
    assert!(report.schema.contains("proxy-resolution-research"));

    let chain = resolve_chain(&snapshot, &test_addr(999));
    assert_eq!(chain.root_kind, ResolvedKind::Direct);
    assert_eq!(chain.implementation, None);
    assert!(chain.findings.is_empty());
    assert!(chain.effective_selectors.is_empty());
}

#[test]
fn twenty_four_kib_adversarial_bytecode_does_not_panic() {
    let adversarial = test_addr(200);
    let proxy = test_addr(201);
    // 24 KiB of PUSH32 0xff... plus a truncated PUSH32 tail and invalid opcodes.
    let mut code = Vec::with_capacity(24 * 1024);
    while code.len() + 33 <= 24 * 1024 - 2 {
        code.push(0x7f);
        code.extend_from_slice(&[0xff; 32]);
    }
    code.resize(24 * 1024 - 2, 0xfe);
    code.extend_from_slice(&[0x7f, 0xab]); // truncated PUSH32 at EOF
    assert_eq!(code.len(), 24 * 1024);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&adversarial, code);
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &adversarial);

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.implementation.as_deref(), Some(adversarial.as_str()));
    assert!(chain.findings.len() < 16);
    let report = resolve_snapshot(&snapshot);
    let json = to_json(&report);
    assert!(json.len() > 50);
    assert!(json.contains("proxy-resolution-research"));
}

#[test]
fn dot_and_json_reports_are_deterministic() {
    let proxy = test_addr(300);
    let beacon = test_addr(301);
    let timelock = test_addr(302);
    let implementation = test_addr(303);
    let clone = test_addr(304);
    let facet_a = test_addr(305);
    let facet_b = test_addr(306);
    let diamond = test_addr(307);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_BEACON_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_BEACON_SLOT, &beacon);
    snapshot.insert_code(&beacon, beacon_bytecode());
    snapshot.set_slot_address(&beacon, &slot_hex(0), &implementation);
    snapshot.set_slot_address(&beacon, &slot_hex(1), &timelock);
    snapshot.insert_code(&timelock, timelock_bytecode());
    snapshot.insert_code(&implementation, erc20_dispatcher());
    snapshot.insert_code(&clone, eip1167_clone(&implementation));
    snapshot.insert_code(&diamond, diamond_proxy_bytecode());
    snapshot.set_diamond_facets(&diamond, &[facet_a.clone(), facet_b.clone()]);
    snapshot.insert_code(
        &facet_a,
        dispatcher_contract(&[selector_of("totalSupply()").as_str()]),
    );
    snapshot.insert_code(
        &facet_b,
        dispatcher_contract(&[selector_of("balanceOf(address)").as_str()]),
    );
    snapshot.set_slot_address(&diamond, SLOT_ZERO, &timelock);

    let report_a = resolve_snapshot(&snapshot);
    let report_b = resolve_snapshot(&snapshot);
    assert_eq!(report_a, report_b);

    let json_a = to_json(&report_a);
    let json_b = to_json(&report_b);
    assert_eq!(json_a, json_b);

    let dot_a = to_dot(&report_a);
    let dot_b = to_dot(&report_b);
    assert_eq!(dot_a, dot_b);

    assert!(dot_a.starts_with("digraph proxy_resolution {\n"));
    assert!(dot_a.ends_with("}\n"));
    assert!(dot_a.contains(&format!("\"{}\"", proxy)));
    assert!(dot_a.contains("authority:timelock_governed"));
    let parsed: serde_json::Value = serde_json::from_str(&json_a).expect("valid JSON report");
    assert_eq!(parsed["schema"], "evm-atlas.proxy-resolution-research.v1");
    let chain = chain_by_start(&report_a, &proxy);
    assert_eq!(chain.authority, Some(Authority::TimelockGoverned));
}

#[test]
fn already_initialized_uups_is_not_flagged_but_zero_state_is_critical() {
    let proxy_a = test_addr(400);
    let implementation_a = test_addr(401);
    let body_upgrade = vec![PUSH0, PUSH0, PUSH0, PUSH0, 0xf4, STOP];

    let mut impl_code = build_dispatcher(
        0,
        &[
            (SELECTOR_INITIALIZE, guarded_initialize_body(0)),
            (SELECTOR_UPGRADE_TO, body_upgrade.clone()),
        ],
    );
    impl_code.extend_from_slice(&[JUMPDEST, STOP]);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy_a, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&proxy_a, EIP1967_IMPL_SLOT, &implementation_a);
    snapshot.insert_code(&implementation_a, impl_code.clone());
    let mut initialized = [0u8; 32];
    initialized[31] = 0xff;
    snapshot.set_storage_word(&implementation_a, &slot_hex(0), initialized);

    let chain_a = resolve_chain(&snapshot, &proxy_a);
    assert!(!has_finding(
        &chain_a,
        FindingKind::UninitializedUupsImplementation
    ));

    // Identical code without the initialized storage mark is genuinely vulnerable.
    let proxy_b = test_addr(402);
    let implementation_b = test_addr(403);
    let mut uninitialized = Snapshot::default();
    uninitialized.insert_code(&proxy_b, standard_slot_proxy(EIP1967_IMPL_SLOT));
    uninitialized.set_slot_address(&proxy_b, EIP1967_IMPL_SLOT, &implementation_b);
    uninitialized.insert_code(&implementation_b, impl_code);

    let chain_b = resolve_chain(&uninitialized, &proxy_b);
    let finding = chain_b
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::UninitializedUupsImplementation)
        .expect("expected uninitialized UUPS finding");
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.address.as_deref(), Some(implementation_b.as_str()));
}

#[test]
fn unprotected_initialize_setting_owner_from_caller_is_flagged() {
    let proxy = test_addr(410);
    let implementation = test_addr(411);
    let body_upgrade = vec![PUSH0, PUSH0, PUSH0, PUSH0, 0xf4, STOP];
    // initialize() writes owner = msg.sender but performs no access-check branch.
    let init_body = vec![CALLER, PUSH1, 0x00, 0x55, STOP];

    let mut impl_code = build_dispatcher(
        0,
        &[
            (SELECTOR_INITIALIZE, init_body),
            (SELECTOR_UPGRADE_TO, body_upgrade),
        ],
    );
    impl_code.extend_from_slice(&[JUMPDEST, STOP]);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_IMPL_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.insert_code(&implementation, impl_code);

    let chain = resolve_chain(&snapshot, &proxy);
    let finding = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::UninitializedUupsImplementation)
        .expect("CALLER without a guarding branch must not suppress the finding");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn renounced_admin_zero_and_dead_addresses_are_recognized() {
    for (index, admin) in [ZERO_ADDRESS, DEAD_ADDRESS].iter().enumerate() {
        let proxy = test_addr(420 + index as u64);
        let implementation = test_addr(422 + index as u64);
        let mut snapshot = Snapshot::default();
        snapshot.insert_code(&proxy, transparent_proxy_with_admin(&[]));
        snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
        snapshot.set_slot_address(&proxy, EIP1967_ADMIN_SLOT, admin);
        snapshot.insert_code(&implementation, erc20_dispatcher());

        let chain = resolve_chain(&snapshot, &proxy);
        assert_eq!(chain.root_kind, ResolvedKind::Eip1967Transparent);
        assert_eq!(
            chain.authority,
            Some(Authority::RenouncedAdmin),
            "admin {admin} must classify as renounced"
        );
        assert_eq!(chain.authority_controller, None);
    }
}

#[test]
fn proxy_proxy_admin_safe_multisig_and_timelock_multihop_authority() {
    let proxy = test_addr(430);
    let proxy_admin = test_addr(431);
    let safe = test_addr(432);
    let timelock = test_addr(433);
    let implementation = test_addr(434);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, transparent_proxy_with_admin(&[SELECTOR_UPGRADE_TO]));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.set_slot_address(&proxy, EIP1967_ADMIN_SLOT, &proxy_admin);
    snapshot.insert_code(
        &proxy_admin,
        build_dispatcher(
            0,
            &[
                (SELECTOR_OWNER, getter_body(0)),
                (SELECTOR_UPGRADE_TO, vec![STOP]),
            ],
        ),
    );
    snapshot.set_slot_address(&proxy_admin, &slot_hex(0), &safe);
    snapshot.insert_code(&safe, multisig_bytecode());
    snapshot.insert_code(&timelock, timelock_bytecode());
    snapshot.insert_code(&implementation, erc20_dispatcher());

    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.authority, Some(Authority::MultisigControlled));
    assert_eq!(chain.authority_controller.as_deref(), Some(safe.as_str()));

    // Proxy -> ProxyAdmin -> Timelock (with Safe behind it) resolves past ProxyAdmin.
    snapshot.set_slot_address(&proxy_admin, &slot_hex(0), &timelock);
    let chain = resolve_chain(&snapshot, &proxy);
    assert_eq!(chain.authority, Some(Authority::TimelockGoverned));
    assert_eq!(
        chain.authority_controller.as_deref(),
        Some(timelock.as_str())
    );
}

#[test]
fn self_pointing_diamond_facet_cycle_is_detected_without_unbounded_recursion() {
    let diamond = test_addr(440);
    let facet = test_addr(441);
    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&diamond, diamond_proxy_bytecode());
    snapshot.set_diamond_facets(&diamond, &[diamond.clone(), facet.clone()]);
    snapshot.insert_code(
        &facet,
        dispatcher_contract(&[selector_of("totalSupply()").as_str()]),
    );
    snapshot.set_slot_address(&diamond, SLOT_ZERO, &test_addr(442));

    let chain = resolve_chain(&snapshot, &diamond);
    assert_eq!(chain.root_kind, ResolvedKind::Eip2535Diamond);
    let cycle = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::ProxyCycle)
        .expect("expected self-pointing diamond facet cycle");
    assert_eq!(cycle.severity, Severity::Critical);
    assert_eq!(cycle.address.as_deref(), Some(diamond.as_str()));
    assert!(chain.hops.len() <= MAX_HOPS);
    assert_eq!(chain.implementation, None);
    assert!(
        chain
            .implementation_selectors
            .contains(&selector_of("totalSupply()"))
    );

    let report = resolve_snapshot(&snapshot);
    let again = resolve_snapshot(&snapshot);
    assert_eq!(to_json(&report), to_json(&again));
    assert_eq!(to_dot(&report), to_dot(&again));
}

#[test]
fn unguarded_proxy_selector_clash_differs_from_admin_gated_transparent_proxy() {
    let implementation = test_addr(450);
    let gated_proxy = test_addr(451);
    let unguarded_proxy = test_addr(452);
    let admin = test_addr(453);

    let mut impl_code = build_dispatcher(
        0,
        &[
            (SELECTOR_UPGRADE_TO, vec![STOP]),
            (selector_of("totalSupply()").as_str(), vec![STOP]),
        ],
    );
    impl_code.extend_from_slice(&[JUMPDEST, STOP]);

    let mut gated = Snapshot::default();
    gated.insert_code(
        &gated_proxy,
        transparent_proxy_with_admin(&[SELECTOR_UPGRADE_TO]),
    );
    gated.set_slot_address(&gated_proxy, EIP1967_IMPL_SLOT, &implementation);
    gated.set_slot_address(&gated_proxy, EIP1967_ADMIN_SLOT, &admin);
    gated.insert_code(&implementation, impl_code.clone());
    let chain_gated = resolve_chain(&gated, &gated_proxy);
    assert_eq!(chain_gated.root_kind, ResolvedKind::Eip1967Transparent);
    assert!(has_finding(
        &chain_gated,
        FindingKind::TransparentAdminSeparated
    ));
    assert!(!has_finding(&chain_gated, FindingKind::SelectorClash));

    let mut unguarded = Snapshot::default();
    unguarded.insert_code(
        &unguarded_proxy,
        proxy_with_clashing_selector(SELECTOR_UPGRADE_TO),
    );
    unguarded.set_slot_address(&unguarded_proxy, EIP1967_IMPL_SLOT, &implementation);
    unguarded.set_slot_address(&unguarded_proxy, EIP1967_ADMIN_SLOT, &admin);
    unguarded.insert_code(&implementation, impl_code);
    let chain_unguarded = resolve_chain(&unguarded, &unguarded_proxy);
    assert_eq!(chain_unguarded.root_kind, ResolvedKind::Eip1967Transparent);
    assert!(has_finding(
        &chain_unguarded,
        FindingKind::TransparentAdminNotSeparated
    ));
    let clash = chain_unguarded
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::SelectorClash)
        .expect("unguarded proxy selector must clash with implementation");
    assert_eq!(clash.severity, Severity::Critical);
    assert!(clash.detail.contains(SELECTOR_UPGRADE_TO));
}

#[test]
fn beacon_pointing_to_eoa_is_flagged() {
    let proxy = test_addr(460);
    let beacon = test_addr(461);
    let eoa = test_addr(462);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_BEACON_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_BEACON_SLOT, &beacon);
    snapshot.insert_code(&beacon, beacon_bytecode());
    snapshot.set_slot_address(&beacon, &slot_hex(0), &eoa);

    let chain = resolve_chain(&snapshot, &proxy);
    let finding = chain
        .findings
        .iter()
        .find(|f| {
            f.kind == FindingKind::EmptyOrEoaImplementation
                && f.address.as_deref() == Some(eoa.as_str())
        })
        .expect("expected beacon EOA implementation finding");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(chain.implementation.as_deref(), Some(eoa.as_str()));

    // Beacon whose implementation getter is empty/zero must also be flagged.
    let zero_proxy = test_addr(463);
    let zero_beacon = test_addr(464);
    snapshot.insert_code(&zero_proxy, standard_slot_proxy(EIP1967_BEACON_SLOT));
    snapshot.set_slot_address(&zero_proxy, EIP1967_BEACON_SLOT, &zero_beacon);
    snapshot.insert_code(&zero_beacon, beacon_bytecode());

    let chain_zero = resolve_chain(&snapshot, &zero_proxy);
    assert!(has_finding(
        &chain_zero,
        FindingKind::EmptyOrEoaImplementation
    ));
    assert!(chain_zero.implementation.is_none());
}

#[test]
fn beacon_cycle_reentering_proxy_is_detected() {
    let proxy = test_addr(470);
    let beacon = test_addr(471);

    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, standard_slot_proxy(EIP1967_BEACON_SLOT));
    snapshot.set_slot_address(&proxy, EIP1967_BEACON_SLOT, &beacon);
    snapshot.insert_code(&beacon, beacon_bytecode());
    snapshot.set_slot_address(&beacon, &slot_hex(0), &proxy);

    let chain = resolve_chain(&snapshot, &proxy);
    let cycle = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::ProxyCycle)
        .expect("expected beacon-to-proxy cycle finding");
    assert_eq!(cycle.severity, Severity::Critical);
    assert_eq!(cycle.address.as_deref(), Some(proxy.as_str()));
    assert!(chain.hops.len() <= MAX_HOPS);
}

#[test]
fn four_byte_hash_collision_selector_clash_is_detected() {
    let burn_selector = selector_of("burn(uint256)");
    let collate_selector = selector_of("collate_propagate_storage(bytes16)");
    assert_eq!(burn_selector, "0x42966c68");
    assert_eq!(burn_selector, collate_selector);

    let proxy = test_addr(480);
    let implementation = test_addr(481);
    let mut snapshot = Snapshot::default();
    snapshot.insert_code(&proxy, proxy_with_clashing_selector(&burn_selector));
    snapshot.set_slot_address(&proxy, EIP1967_IMPL_SLOT, &implementation);
    snapshot.insert_code(
        &implementation,
        dispatcher_contract(&[collate_selector.as_str()]),
    );

    let chain = resolve_chain(&snapshot, &proxy);
    let clash = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::SelectorClash)
        .expect("expected 4-byte hash collision clash");
    assert_eq!(clash.severity, Severity::High);
    assert!(clash.detail.contains(&burn_selector));

    // A colliding selector equal to upgradeTo(address) is a privileged critical clash.
    let privileged_proxy = test_addr(482);
    let privileged_implementation = test_addr(483);
    let mut privileged = Snapshot::default();
    privileged.insert_code(
        &privileged_proxy,
        proxy_with_clashing_selector(SELECTOR_UPGRADE_TO),
    );
    privileged.set_slot_address(
        &privileged_proxy,
        EIP1967_IMPL_SLOT,
        &privileged_implementation,
    );
    let mut impl_code = build_dispatcher(0, &[(SELECTOR_UPGRADE_TO, vec![STOP])]);
    impl_code.extend_from_slice(&[JUMPDEST, STOP]);
    privileged.insert_code(&privileged_implementation, impl_code);

    let chain = resolve_chain(&privileged, &privileged_proxy);
    let clash = chain
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::SelectorClash)
        .expect("expected upgradeTo selector collision clash");
    assert_eq!(clash.severity, Severity::Critical);
    assert!(clash.detail.contains(SELECTOR_UPGRADE_TO));
}

#[test]
fn malformed_hex_and_dirty_storage_word_extraction_does_not_panic() {
    // Dirty high 12 bytes must be masked away; the low 20 bytes are the address.
    let mut word = [0xffu8; 32];
    word[12..32].copy_from_slice(&parse_address_bytes(&test_addr(0x1234)));
    assert_eq!(
        word_to_address(&word).as_deref(),
        Some(test_addr(0x1234).as_str())
    );
    // High bytes set but low 20 bytes zero means the zero address, not garbage.
    let mut dirty_zero = [0xffu8; 32];
    dirty_zero[12..32].fill(0);
    assert_eq!(word_to_address(&dirty_zero), None);

    // Malformed / truncated hex inputs must degrade to zero rather than panic.
    assert_eq!(parse_address_bytes("0x1234"), [0u8; 20]);
    assert_eq!(parse_address_bytes("not-hex"), [0u8; 20]);
    assert_eq!(address_to_word("zz"), [0u8; 32]);
    assert_eq!(normalize_slot("0x1").len(), 66);
    assert_eq!(selector_bytes("0x12"), [0u8; 4]);
    assert_eq!(push32_slot("malformed").len(), 33);

    let mut snapshot = Snapshot::default();
    snapshot.set_slot_address("0x1234", "0x1", "bad-address");
    assert_eq!(snapshot.word("0x1234", "0x1"), Some([0u8; 32]));
}
