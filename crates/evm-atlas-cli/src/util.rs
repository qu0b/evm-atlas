use anyhow::{Context, Result, bail};
use evm_re::decode_hex_bytecode;
use serde_json::{Value, json};
use std::io::Read;

pub fn load_bytecode_arg(arg: &str) -> Result<Vec<u8>> {
    let raw_hex = if arg == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read bytecode from stdin")?;
        buf
    } else if let Some(path) = arg.strip_prefix('@') {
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
    let trimmed = block.trim();
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_part, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Normalize a 4-byte function selector to canonical lowercase `0x` + 8 hex digits.
pub fn normalize_selector(input: &str) -> Result<String> {
    let trimmed = input.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if body.len() != 8 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!(
            "invalid 4-byte selector {input:?}: expected exactly 8 hex digits with optional 0x prefix"
        );
    }
    Ok(format!("0x{}", body.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_file(tag: &str, contents: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "evm-atlas-util-test-{tag}-{}-{id}.hex",
            std::process::id()
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn load_bytecode_arg_accepts_literal_and_file() {
        assert_eq!(
            load_bytecode_arg("0x6080604052").unwrap(),
            vec![0x60, 0x80, 0x60, 0x40, 0x52]
        );
        assert_eq!(load_bytecode_arg("6080604052").unwrap().len(), 5);

        let path = temp_file("ok", "0x60016000\n");
        let arg = format!("@{}", path.display());
        assert_eq!(
            load_bytecode_arg(&arg).unwrap(),
            vec![0x60, 0x01, 0x60, 0x00]
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn load_bytecode_arg_reports_missing_file_and_bad_hex() {
        let missing = temp_file("missing", "");
        std::fs::remove_file(&missing).unwrap();
        let arg = format!("@{}", missing.display());
        let err = load_bytecode_arg(&arg).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("failed to read"), "unexpected error: {msg}");

        let err = load_bytecode_arg("0xnothex").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("invalid hex bytecode"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn parse_block_num_handles_whitespace_and_hex_prefixes() {
        assert_eq!(parse_block_num("123"), Some(123));
        assert_eq!(parse_block_num(" 42 \n"), Some(42));
        assert_eq!(parse_block_num("0x2a"), Some(42));
        assert_eq!(parse_block_num(" 0X2A\t"), Some(42));
        assert_eq!(parse_block_num("0xffffffffffffffff"), Some(u64::MAX));
        assert_eq!(parse_block_num("0x"), None);
        assert_eq!(parse_block_num("0xzz"), None);
        assert_eq!(parse_block_num("-1"), None);
        assert_eq!(parse_block_num("   "), None);
    }

    #[test]
    fn normalize_selector_accepts_prefixed_and_bare_hex() {
        assert_eq!(normalize_selector("a9059cbb").unwrap(), "0xa9059cbb");
        assert_eq!(normalize_selector("0xa9059cbb").unwrap(), "0xa9059cbb");
        assert_eq!(normalize_selector("0xA9059CBB").unwrap(), "0xa9059cbb");
        assert_eq!(normalize_selector(" \t0XDeadBeef\n").unwrap(), "0xdeadbeef");
    }

    #[test]
    fn normalize_selector_rejects_malformed_inputs() {
        for bad in [
            "",
            "0x",
            "0xa9059cb",
            "0xa9059cbb0",
            "0xzzzzzzzz",
            "a9059cbg",
            "0x a9059cbb",
        ] {
            let err = normalize_selector(bad).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("invalid 4-byte selector"),
                "input {bad:?} produced unexpected error: {msg}"
            );
        }
    }
}
