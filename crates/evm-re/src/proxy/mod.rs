//! Proxy / clone / delegation pattern detection.
//!
//! Pattern detectors live in `proxy/idioms/` and are discovered at build time by
//! `crates/evm-re/build.rs` (zero-touch registry, see `crates/evm-re/PASSES.md`).

use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod forward;
mod idioms;
mod slots;
mod word;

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
    /// Implementation address embedded in the code (EIP-1167, EIP-7702, or a constant/immutable).
    pub static_target: Option<String>,
    /// Storage slots to query on-chain via `eth_getStorageAt`, most likely implementation first:
    /// slots a forwarded call was seen to use, then standard slots the code only mentions.
    pub slots_to_probe: Vec<String>,
    /// True if bytecode contains at least one DELEGATECALL instruction.
    pub has_delegatecall: bool,
    /// Every place whose code an unmatched call can run on this contract's storage: an address, `slot 0x..`,
    /// `answer of ..` for a beacon, or a description. `kind` says how the call gets to one of them. Another one can
    /// be a back door for a single caller.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Some way of an unmatched call could not be followed to its end, or there are too many targets, so `targets`
    /// may lack one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub targets_incomplete: bool,
}

/// Facts about the bytecode shared by all idioms.
#[derive(Debug)]
struct Evidence {
    has_delegatecall: bool,
    forwarding: forward::Forwarding,
    pushed_words: BTreeSet<[u8; 32]>,
    pushed_selectors: BTreeSet<[u8; 4]>,
}

impl Evidence {
    fn collect(code: &[u8], insns: &[Instruction]) -> Self {
        let has_delegatecall = insns.iter().any(|i| i.opcode.byte == 0xf4);
        let pushes = |byte| insns.iter().filter(move |i| i.opcode.byte == byte);
        Self {
            has_delegatecall,
            forwarding: if insns.iter().any(|i| matches!(i.opcode.byte, 0xf2 | 0xf4)) {
                forward::walk(code, insns)
            } else {
                forward::Forwarding::default()
            },
            pushed_words: pushes(0x7f)
                .filter_map(Instruction::imm_as_word32)
                .collect(),
            pushed_selectors: pushes(0x63)
                .filter_map(Instruction::imm_as_selector4)
                .collect(),
        }
    }

    fn mentions(&self, slot: &str) -> bool {
        self.pushed_words
            .iter()
            .chain(&self.forwarding.slots_read)
            .any(|word| hex::encode(word) == slot)
    }

    fn is_target_slot(&self, slot: &str) -> bool {
        self.forwarding.origins.iter().any(|origin| match origin {
            forward::Origin::Slot(s)
            | forward::Origin::Answer {
                from: forward::Place::Slot(s),
                ..
            } => slot.strip_prefix("0x") == Some(hex::encode(s).as_str()),
            _ => false,
        })
    }
}

/// Detect proxy / clone / delegation patterns from raw runtime bytecode and decoded instructions.
pub fn detect_proxy(raw_bytecode: &[u8], insns: &[Instruction]) -> ProxyInfo {
    let evidence = Evidence::collect(raw_bytecode, insns);
    let ctx = idioms::Context {
        raw_bytecode,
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
    let mut slots_to_probe: Vec<String> = Vec::new();
    if !exact_static {
        let requested: BTreeSet<&String> =
            evals.iter().flat_map(|(_, e)| &e.slots_to_probe).collect();
        slots_to_probe = requested.into_iter().cloned().collect();
        slots_to_probe.sort_by_key(|slot| {
            let standard = slots::PROBE_ORDER
                .iter()
                .position(|s| slot.strip_prefix("0x") == Some(*s));
            (
                !evidence.is_target_slot(slot),
                standard.unwrap_or(slots::PROBE_ORDER.len()),
            )
        });
    }

    let forwarding = &evidence.forwarding;
    let targets: BTreeSet<String> = (forwarding.origins.iter())
        .chain(&forwarding.others)
        .filter(|&origin| *origin != forward::Origin::Nowhere)
        .map(ToString::to_string)
        .chain(static_target.clone())
        .collect();

    ProxyInfo {
        kind,
        static_target,
        slots_to_probe,
        has_delegatecall,
        targets: targets.into_iter().collect(),
        targets_incomplete: forwarding.is_partial,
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
            targets: Vec::new(),
            targets_incomplete: false,
        };
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["kind"], "eip1167_minimal_proxy");
        assert!(json.get("static_target").is_some());
        assert!(json.get("slots_to_probe").is_some());
        assert!(json.get("has_delegatecall").is_some());
        // Reports that were stored before these fields existed look like this.
        assert!(json.get("targets").is_none() && json.get("targets_incomplete").is_none());
        assert_eq!(serde_json::from_value::<ProxyInfo>(json).unwrap(), info);
    }
}
