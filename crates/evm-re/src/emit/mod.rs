//! Solidity skeleton emission for reverse-engineered contracts.
//!
//! The public entrypoint [`emit_solidity_skeleton`] is split across focused submodules:
//! - [`header`]: SPDX + NatSpec metadata/proxy header and contract name
//! - [`storage`]: flat and mapping storage slot declarations
//! - [`events`]: resolved and unresolved event topic declarations
//! - [`functions`]: resolved and unresolved external function stubs + fallback

mod events;
mod functions;
mod header;
mod storage;

use crate::ContractAnalysis;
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
    header::write_header(&mut out, analysis);
    let _ = writeln!(out);
    let _ = writeln!(out, "pragma solidity ^0.8.0;");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "contract Contract_{} {{",
        header::contract_short_hash(&analysis.codehash)
    );

    storage::write_storage(&mut out, analysis);
    events::write_events(&mut out, analysis, ev_names);
    functions::write_functions(&mut out, analysis, fn_names);

    let _ = writeln!(out, "}}");
    out
}
