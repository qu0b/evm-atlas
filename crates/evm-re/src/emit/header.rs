use super::sanitize_line_comment;
use crate::ContractAnalysis;
use crate::proxy::ProxyKind;
use std::fmt::Write;

/// Short contract identifier suffix derived from the codehash.
/// Restricts itself to lowercase hex so malformed/hostile codehash values can never produce an
/// invalid Solidity identifier. Never panics on malformed or short codehash strings.
pub(crate) fn contract_short_hash(codehash: &str) -> String {
    let hex = codehash
        .strip_prefix("0x")
        .or_else(|| codehash.strip_prefix("0X"))
        .unwrap_or(codehash);
    let frag: String = hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(8)
        .collect();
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

/// Emit the NatSpec block only; the caller writes the `pragma` before this and the `contract`
/// declaration immediately after it, so solc attaches the documentation to the contract.
pub(crate) fn write_header(out: &mut String, analysis: &ContractAnalysis) {
    let codehash = sanitize_line_comment(&analysis.codehash);
    let _ = writeln!(
        out,
        "/// @title Contract_{}",
        contract_short_hash(&analysis.codehash)
    );
    let _ = writeln!(
        out,
        "/// @notice Reverse-engineered Solidity skeleton emitted by evm-atlas (evm-re v0.1)."
    );
    let _ = writeln!(out, "/// @dev Codehash: {codehash}");
    let _ = writeln!(
        out,
        "/// @dev Runtime size: {} bytes ({} executable, {} instructions, {} basic blocks)",
        analysis.raw_len, analysis.exec_len, analysis.instruction_count, analysis.block_count
    );

    let (compiler, version, ipfs, swarm) = match &analysis.metadata {
        Some(meta) => (
            sanitize_line_comment(meta.compiler.as_deref().unwrap_or("unknown")),
            sanitize_line_comment(meta.compiler_version.as_deref().unwrap_or("unknown")),
            sanitize_line_comment(meta.ipfs_hex.as_deref().unwrap_or("none")),
            sanitize_line_comment(meta.swarm_hex.as_deref().unwrap_or("none")),
        ),
        None => (
            "unknown".to_string(),
            "unknown".to_string(),
            "none".to_string(),
            "none".to_string(),
        ),
    };
    let _ = writeln!(
        out,
        "/// @dev Metadata: compiler={compiler} version={version} ipfs={ipfs} swarm={swarm}"
    );

    let static_target =
        sanitize_line_comment(analysis.proxy.static_target.as_deref().unwrap_or("none"));
    let _ = writeln!(
        out,
        "/// @dev Proxy: kind={} static_target={static_target} delegatecall={}",
        proxy_kind_name(&analysis.proxy.kind),
        analysis.proxy.has_delegatecall
    );
    if !analysis.proxy.slots_to_probe.is_empty() {
        let probe_slots: Vec<String> = analysis
            .proxy
            .slots_to_probe
            .iter()
            .map(|slot| sanitize_line_comment(slot))
            .collect();
        let _ = writeln!(out, "/// @dev Probe slots: {}", probe_slots.join(", "));
    }
    let proxy = &analysis.proxy;
    let targets = sanitize_line_comment(&proxy.targets.join(", "));
    // The lines above name the target of most proxies.
    let is_named = |target: &String| {
        proxy.static_target.as_ref() == Some(target)
            || target.strip_prefix("slot ") == proxy.slots_to_probe.first().map(String::as_str)
    };
    if proxy.targets.len() > 1 {
        let _ = writeln!(
            out,
            "/// @dev CAUTION: unmatched calls can run the code of {} places: {targets}",
            proxy.targets.len()
        );
    } else if !proxy.targets.iter().all(is_named) {
        let _ = writeln!(out, "/// @dev Unmatched calls run the code of: {targets}");
    }
    if proxy.targets_incomplete {
        out.push_str(
            "/// @dev CAUTION: unmatched calls may run the code of other contracts on ways that could not be followed\n",
        );
    }
    // What a pass has left out is missing here as well.
    for note in &analysis.diagnostics {
        let (pass, message) = (&note.pass, &note.message);
        let _ = writeln!(
            out,
            "/// @dev CAUTION: {}",
            sanitize_line_comment(&format!("{message} ({pass})"))
        );
    }
}
