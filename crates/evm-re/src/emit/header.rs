use crate::ContractAnalysis;
use crate::proxy::ProxyKind;
use std::fmt::Write;

/// Short contract identifier suffix derived from the codehash.
/// Never panics on malformed or short codehash strings.
pub(crate) fn contract_short_hash(codehash: &str) -> String {
    let hex = codehash
        .strip_prefix("0x")
        .or_else(|| codehash.strip_prefix("0X"))
        .unwrap_or(codehash);
    let frag: String = hex.chars().take(8).collect();
    if frag.is_empty() {
        "unknown".to_string()
    } else {
        frag.to_ascii_lowercase()
    }
}

fn proxy_kind_name(kind: &ProxyKind) -> &'static str {
    match kind {
        ProxyKind::None => "none",
        ProxyKind::Eip1167MinimalProxy => "eip1167_minimal_proxy",
        ProxyKind::Eip7702Delegation => "eip7702_delegation",
        ProxyKind::Eip1967TransparentOrUups => "eip1967_transparent_or_uups",
        ProxyKind::Eip1967BeaconProxy => "eip1967_beacon_proxy",
        ProxyKind::Eip1822Uups => "eip1822_uups",
        ProxyKind::ZeppelinOsLegacyProxy => "zeppelin_os_legacy_proxy",
        ProxyKind::Eip2535Diamond => "eip2535_diamond",
        ProxyKind::CustomDelegatecallProxy => "custom_delegatecall_proxy",
    }
}

pub(crate) fn write_header(out: &mut String, analysis: &ContractAnalysis) {
    let _ = writeln!(out, "// SPDX-License-Identifier: UNLICENSED");
    let _ = writeln!(
        out,
        "/// @title Contract_{}",
        contract_short_hash(&analysis.codehash)
    );
    let _ = writeln!(
        out,
        "/// @notice Reverse-engineered Solidity skeleton emitted by evm-atlas (evm-re v0.1)."
    );
    let _ = writeln!(out, "/// @dev Codehash: {}", analysis.codehash);
    let _ = writeln!(
        out,
        "/// @dev Runtime size: {} bytes ({} executable, {} instructions, {} basic blocks)",
        analysis.raw_len, analysis.exec_len, analysis.instruction_count, analysis.block_count
    );

    let (compiler, version, ipfs, swarm) = match &analysis.metadata {
        Some(meta) => (
            meta.compiler.as_deref().unwrap_or("unknown"),
            meta.compiler_version.as_deref().unwrap_or("unknown"),
            meta.ipfs_hex.as_deref().unwrap_or("none"),
            meta.swarm_hex.as_deref().unwrap_or("none"),
        ),
        None => ("unknown", "unknown", "none", "none"),
    };
    let _ = writeln!(
        out,
        "/// @dev Metadata: compiler={compiler} version={version} ipfs={ipfs} swarm={swarm}"
    );

    let _ = writeln!(
        out,
        "/// @dev Proxy: kind={} static_target={} delegatecall={}",
        proxy_kind_name(&analysis.proxy.kind),
        analysis.proxy.static_target.as_deref().unwrap_or("none"),
        analysis.proxy.has_delegatecall
    );
    if !analysis.proxy.slots_to_probe.is_empty() {
        let _ = writeln!(
            out,
            "/// @dev Probe slots: {}",
            analysis.proxy.slots_to_probe.join(", ")
        );
    }
}
