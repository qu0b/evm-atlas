use crate::ContractAnalysis;
use crate::ir::StorageAccessKind;
use crate::proxy::ProxyKind;
use crate::selector::Mutability;
use std::collections::BTreeMap;
use std::fmt::Write;

/// Emit a Solidity-like reverse-engineered interface & storage skeleton for a contract.
/// `fn_names` maps `0x12345678` -> candidate signature (e.g. `transfer(address,uint256)`).
/// `ev_names` maps `0x<64-hex>` -> candidate event signature (e.g. `Transfer(address,address,uint256)`).
pub fn emit_solidity_skeleton(
    analysis: &ContractAnalysis,
    fn_names: &BTreeMap<String, Vec<String>>,
    ev_names: &BTreeMap<String, Vec<String>>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: UNLICENSED");
    let _ = writeln!(out, "// Reverse-engineered by evm-atlas (evm-re v0.1)");
    let _ = writeln!(out, "// Codehash: {}", analysis.codehash);
    let _ = writeln!(
        out,
        "// Runtime size: {} bytes ({} executable, {} instructions, {} basic blocks)",
        analysis.raw_len, analysis.exec_len, analysis.instruction_count, analysis.block_count
    );
    if let Some(meta) = &analysis.metadata {
        let _ = writeln!(
            out,
            "// Metadata: compiler={} version={} ipfs={} swarm={}",
            meta.compiler.as_deref().unwrap_or("unknown"),
            meta.compiler_version.as_deref().unwrap_or("unknown"),
            meta.ipfs_hex.as_deref().unwrap_or("none"),
            meta.swarm_hex.as_deref().unwrap_or("none")
        );
    }
    if analysis.proxy.kind != ProxyKind::None {
        let _ = writeln!(
            out,
            "// Proxy detected: {:?} (static_target={})",
            analysis.proxy.kind,
            analysis.proxy.static_target.as_deref().unwrap_or("dynamic")
        );
        if !analysis.proxy.slots_to_probe.is_empty() {
            let _ = writeln!(
                out,
                "// Probe slots: {}",
                analysis.proxy.slots_to_probe.join(", ")
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "pragma solidity ^0.8.0;");
    let _ = writeln!(out);
    let short_hash = &analysis.codehash[2..10];
    let _ = writeln!(out, "contract Contract_{short_hash} {{");

    // Storage layout section
    if !analysis.symbolic.storage_slots.is_empty() {
        let _ = writeln!(out, "    // --- Recovered Storage Slots ---");
        for s in &analysis.symbolic.storage_slots {
            let rw = match s.access {
                StorageAccessKind::Read => "read",
                StorageAccessKind::Write => "write",
                StorageAccessKind::ReadWrite => "read/write",
            };
            if s.is_mapping {
                let _ = writeln!(
                    out,
                    "    mapping(bytes32 => bytes32) internal mapping_slot_{}; // {} ({})",
                    s.slot.trim_start_matches("0x"),
                    s.slot,
                    rw
                );
            } else {
                let _ = writeln!(
                    out,
                    "    bytes32 internal slot_{}; // {} ({})",
                    s.slot.trim_start_matches("0x"),
                    s.slot,
                    rw
                );
            }
        }
        let _ = writeln!(out);
    }

    // Events section
    if !analysis.dispatch.events.is_empty() {
        let _ = writeln!(out, "    // --- Recovered Events ---");
        for ev in &analysis.dispatch.events {
            if let Some(cands) = ev_names.get(&ev.topic0)
                && let Some(first) = cands.first()
            {
                let _ = writeln!(out, "    event {first}; // topic0={}", ev.topic0);
            } else {
                let _ = writeln!(
                    out,
                    "    // event UnknownEvent_{} (LOG{}, topic0={})",
                    &ev.topic0[2..10],
                    ev.log_arity,
                    ev.topic0
                );
            }
        }
        let _ = writeln!(out);
    }

    // Functions section
    if !analysis.dispatch.functions.is_empty() {
        let _ = writeln!(out, "    // --- Recovered External Functions ---");
        for f in &analysis.dispatch.functions {
            let mut_kw = match f.mutability {
                Mutability::Pure => " pure",
                Mutability::View => " view",
                Mutability::Payable => " payable",
                Mutability::Nonpayable => "",
            };
            if let Some(cands) = fn_names.get(&f.selector)
                && let Some(first) = cands.first()
            {
                let alt = if cands.len() > 1 {
                    format!(" | alts: {}", cands[1..cands.len().min(3)].join(", "))
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "    function {first} external{mut_kw} {{ /* selector={} entry=0x{:x} blocks={}{} */ }}",
                    f.selector, f.entry_pc, f.reachable_blocks, alt
                );
            } else {
                let _ = writeln!(
                    out,
                    "    function unresolved_{}() external{mut_kw} {{ /* selector={} entry=0x{:x} blocks={} */ }}",
                    &f.selector[2..],
                    f.selector,
                    f.entry_pc,
                    f.reachable_blocks
                );
            }
        }
    }

    if analysis.dispatch.has_fallback_or_receive {
        let _ = writeln!(out, "    fallback() external payable {{ /* detected */ }}");
    }

    let _ = writeln!(out, "}}");
    out
}
