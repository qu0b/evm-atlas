//! Proxy / clone / delegation pattern detection.
//!
//! Pattern detectors live in `proxy/idioms/` and are discovered at build time by
//! `crates/evm-re/build.rs` (zero-touch registry, see `crates/evm-re/PASSES.md`).

use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod idioms;
mod slots;
mod symbolic;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    None,
    Eip1167MinimalProxy,
    Eip7702Delegation,
    Eip1967TransparentOrUups,
    Eip1967BeaconProxy,
    Eip1822Uups,
    ZeppelinOsLegacyProxy,
    Eip2535Diamond,
    CustomDelegatecallProxy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyInfo {
    pub kind: ProxyKind,
    /// Statically embedded implementation address (for EIP-1167 / EIP-7702).
    pub static_target: Option<String>,
    /// Relevant EIP storage slots to query on-chain via `eth_getStorageAt`.
    pub slots_to_probe: Vec<String>,
    /// True if bytecode contains at least one DELEGATECALL instruction.
    pub has_delegatecall: bool,
}

/// Detect proxy / clone / delegation patterns from raw runtime bytecode and decoded instructions.
pub fn detect_proxy(raw_bytecode: &[u8], insns: &[Instruction]) -> ProxyInfo {
    let evidence = symbolic::Evidence::analyze(insns);
    let ctx = idioms::Context {
        raw_bytecode,
        insns,
        evidence: &evidence,
    };

    let mut evals = Vec::new();
    for entry in idioms::all() {
        let eval = (entry.evaluate)(&ctx);
        evals.push((entry, eval));
    }

    // Pick the highest-priority (lowest priority number) matching kind.
    let winner = evals
        .iter()
        .filter(|(_, eval)| eval.kind.is_some())
        .min_by_key(|(entry, _)| (entry.priority, entry.id));

    let kind = winner
        .and_then(|(_, eval)| eval.kind.clone())
        .unwrap_or(ProxyKind::None);

    let static_target = winner
        .and_then(|(_, eval)| eval.static_target.clone())
        .or_else(|| {
            evals
                .iter()
                .find_map(|(_, eval)| eval.static_target.clone())
        });

    let has_delegatecall = winner
        .and_then(|(_, eval)| eval.has_delegatecall)
        .unwrap_or(evidence.has_delegatecall);

    // Exact static patterns (EIP-7702 / EIP-1167) carry no storage slots; avoid
    // picking up noise from disassembling embedded target-address bytes.
    let exact_static = matches!(
        kind,
        ProxyKind::Eip7702Delegation | ProxyKind::Eip1167MinimalProxy
    );
    let mut slots_to_probe = Vec::new();
    if !exact_static {
        // Union of all requested probe slots, in canonical order.
        let mut requested: BTreeSet<String> = BTreeSet::new();
        for (_, eval) in &evals {
            for slot in &eval.slots_to_probe {
                requested.insert(slot.clone());
            }
        }
        for slot in slots::PROBE_ORDER {
            let formatted = format!("0x{slot}");
            if requested.contains(&formatted) {
                slots_to_probe.push(formatted);
            }
        }
        for slot in requested {
            if !slots_to_probe.contains(&slot) {
                slots_to_probe.push(slot);
            }
        }
    }

    ProxyInfo {
        kind,
        static_target,
        slots_to_probe,
        has_delegatecall,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    #[test]
    fn registry_discovers_all_proxy_idioms() {
        let names = idioms::NAMES;
        for expected in [
            "delegatecall_forwarder",
            "eip1167_minimal_proxy",
            "eip1822_uups",
            "eip1967_beacon",
            "eip1967_implementation",
            "eip2535_diamond",
            "eip7702_delegation",
            "zeppelin_os_legacy",
        ] {
            assert!(names.contains(&expected), "missing idiom {expected}");
        }
        let entries = idioms::all();
        let mut priorities: Vec<u8> = entries.iter().map(|e| e.priority).collect();
        priorities.sort_unstable();
        priorities.dedup();
        assert_eq!(
            priorities.len(),
            entries.len(),
            "idiom priorities must be unique"
        );
    }

    #[test]
    fn empty_and_malformed_bytecode_never_panics() {
        for raw in [
            Vec::new(),
            vec![0x60],
            vec![0x63, 0x7a],
            vec![0x7f],
            vec![0xf4],
            vec![0xff; 64],
        ] {
            let info = detect_proxy(&raw, &disassemble(&raw));
            assert!(!info.has_delegatecall || raw.contains(&0xf4));
        }
    }

    #[test]
    fn serializes_backward_compatible_field_names() {
        let info = ProxyInfo {
            kind: ProxyKind::Eip1167MinimalProxy,
            static_target: Some("0x11".repeat(20)),
            slots_to_probe: Vec::new(),
            has_delegatecall: true,
        };
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["kind"], "eip1167_minimal_proxy");
        assert!(json.get("static_target").is_some());
        assert!(json.get("slots_to_probe").is_some());
        assert!(json.get("has_delegatecall").is_some());
    }
}
