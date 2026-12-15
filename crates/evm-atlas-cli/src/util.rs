use anyhow::{Context, Result, bail};
use evm_re::decode_hex_bytecode;
use serde_json::{Value, json};

pub fn load_bytecode_arg(arg: &str) -> Result<Vec<u8>> {
    let raw_hex = if let Some(path) = arg.strip_prefix('@') {
        std::fs::read_to_string(path).with_context(|| format!("failed to read {path}"))?
    } else {
        arg.to_string()
    };
    decode_hex_bytecode(&raw_hex).context("invalid hex bytecode")
}

pub fn rpc_call(
    client: &reqwest::blocking::Client,
    rpc: &str,
    method: &str,
    params: Value,
) -> Result<Value> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let resp: Value = client
        .post(rpc)
        .json(&body)
        .send()
        .context("RPC request failed")?
        .error_for_status()
        .context("RPC returned HTTP error")?
        .json()
        .context("invalid JSON from RPC")?;
    if let Some(err) = resp.get("error") {
        bail!("RPC error for {method}: {err}");
    }
    resp.get("result")
        .cloned()
        .context("missing JSON-RPC result field")
}

pub fn parse_block_num(block: &str) -> Option<u64> {
    if let Some(hex_part) = block.strip_prefix("0x") {
        u64::from_str_radix(hex_part, 16).ok()
    } else {
        block.parse::<u64>().ok()
    }
}
