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
        if path.is_empty() {
            bail!("failed to read bytecode file: empty path after '@'");
        }
        std::fs::read_to_string(path).with_context(|| format!("failed to read {path}"))?
    } else {
        arg.to_string()
    };
    decode_hex_bytecode(&raw_hex).context("invalid hex bytecode")
}

/// Call a node. Errors leave out the URL, because many providers put the API key into it, and
/// people paste errors into public issues.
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
        .map_err(reqwest::Error::without_url)
        .context("RPC request failed")?
        .error_for_status()
        .map_err(reqwest::Error::without_url)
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

/// `url` for a message: without a user, a password, and the query, which signs a private object.
pub fn without_credentials(url: &str) -> String {
    let Ok(mut shown) = reqwest::Url::parse(url) else {
        return "the URL, which is not valid".to_string();
    };
    // Fails only for URLs that cannot have a user.
    let _ = shown.set_username("");
    let _ = shown.set_password(None);
    shown.set_query(None);
    shown.set_fragment(None);
    shown.to_string()
}

pub fn parse_block_num(block: &str) -> Option<u64> {
    let trimmed = block.trim();
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex_part, 16).ok()
    } else {
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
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

/// `text` without the control characters that a terminal obeys. Else a file that somebody else wrote
/// could clear the screen and print another result than the real one.
pub fn printable(text: &str) -> String {
    text.replace(
        |c: char| c.is_control() && c != '\n' && c != '\t',
        "\u{fffd}",
    )
}

/// Write to stdout. If nobody reads it any more, as after `| head`, the rest is dropped without an
/// error. `println!` panics then, and if the disk is full.
pub fn print(text: &str) -> Result<()> {
    use std::io::{ErrorKind, Write, stdout};
    let mut out = stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(err) if err.kind() != ErrorKind::BrokenPipe => {
            Err(err).context("failed to write to stdout")
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempFile {
        path: PathBuf,
    }

    impl TempFile {
        fn new(tag: &str, contents: impl AsRef<[u8]>) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "evm-atlas-util-test-{tag}-{}-{id}.hex",
                std::process::id()
            ));
            std::fs::write(&path, contents).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn arg(&self) -> String {
            format!("@{}", self.path.display())
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn load_bytecode_arg_accepts_literal_and_file() {
        assert_eq!(
            load_bytecode_arg("0x6080604052").unwrap(),
            vec![0x60, 0x80, 0x60, 0x40, 0x52]
        );
        assert_eq!(load_bytecode_arg("6080604052").unwrap().len(), 5);

        let file = TempFile::new("ok", "0x60016000\n");
        assert_eq!(
            load_bytecode_arg(&file.arg()).unwrap(),
            vec![0x60, 0x01, 0x60, 0x00]
        );
    }

    #[test]
    fn load_bytecode_arg_handles_empty_and_whitespace_only_inputs() {
        for literal in ["", "0x", " \n\t  "] {
            assert!(load_bytecode_arg(literal).unwrap().is_empty());
        }
        for contents in ["", "0x", " \n\t  "] {
            let file = TempFile::new("empty", contents);
            assert!(load_bytecode_arg(&file.arg()).unwrap().is_empty());
        }
    }

    #[test]
    fn load_bytecode_arg_reports_missing_file_and_bad_hex() {
        let missing = TempFile::new("missing", "");
        std::fs::remove_file(missing.path()).unwrap();
        let err = load_bytecode_arg(&missing.arg()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("failed to read"), "unexpected error: {msg}");

        for bad in ["0xnothex", "0x123", "12345", "0x60 0g", "0xé"] {
            let err = load_bytecode_arg(bad).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("invalid hex bytecode"),
                "input {bad:?} produced unexpected error: {msg}"
            );
        }

        let odd_file = TempFile::new("odd", "0x123\n");
        let msg = format!("{:#}", load_bytecode_arg(&odd_file.arg()).unwrap_err());
        assert!(
            msg.contains("invalid hex bytecode"),
            "unexpected error: {msg}"
        );

        let empty_arg = format!("{:#}", load_bytecode_arg("@").unwrap_err());
        assert!(
            empty_arg.contains("empty path after '@'"),
            "unexpected error: {empty_arg}"
        );
    }

    #[test]
    fn load_bytecode_arg_reports_invalid_utf8_file() {
        let file = TempFile::new("invalid-utf8", [0xff, 0xfe, 0x80]);
        let msg = format!("{:#}", load_bytecode_arg(&file.arg()).unwrap_err());
        assert!(msg.contains("failed to read"), "unexpected error: {msg}");
        assert!(msg.contains("UTF-8"), "unexpected error: {msg}");
    }

    #[test]
    fn without_credentials_keeps_what_finds_the_file() {
        for (url, shown) in [
            ("https://a.org/x/p.json", "https://a.org/x/p.json"),
            (
                "https://u:pw@a.org:8/p.json?sig=k#f",
                "https://a.org:8/p.json",
            ),
            ("https://token@a.org/p.json", "https://a.org/p.json"),
            ("a.org/p.json?sig=k", "the URL, which is not valid"),
        ] {
            assert_eq!(without_credentials(url), shown);
        }
    }

    #[test]
    fn parse_block_num_handles_whitespace_and_hex_prefixes() {
        assert_eq!(parse_block_num("123"), Some(123));
        assert_eq!(parse_block_num(" 42 \n"), Some(42));
        assert_eq!(parse_block_num("0x2a"), Some(42));
        assert_eq!(parse_block_num(" 0X2A\t"), Some(42));
        assert_eq!(parse_block_num("0X0"), Some(0));
        assert_eq!(parse_block_num("0xffffffffffffffff"), Some(u64::MAX));
        assert_eq!(parse_block_num("0x"), None);
        assert_eq!(parse_block_num("0xzz"), None);
        assert_eq!(parse_block_num("-1"), None);
        assert_eq!(parse_block_num("-0"), None);
        assert_eq!(parse_block_num("0x-1"), None);
        assert_eq!(parse_block_num("0x+1"), None);
        assert_eq!(parse_block_num("+1"), None);
        assert_eq!(parse_block_num("1_0"), None);
        assert_eq!(parse_block_num("   "), None);
    }

    #[test]
    fn parse_block_num_rejects_overflow() {
        assert_eq!(parse_block_num("18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_block_num("18446744073709551616"), None);
        assert_eq!(parse_block_num("0x10000000000000000"), None);
    }

    #[test]
    fn normalize_selector_accepts_prefixed_and_bare_hex() {
        assert_eq!(normalize_selector("a9059cbb").unwrap(), "0xa9059cbb");
        assert_eq!(normalize_selector("0xa9059cbb").unwrap(), "0xa9059cbb");
        assert_eq!(normalize_selector("0xA9059CBB").unwrap(), "0xa9059cbb");
        assert_eq!(normalize_selector(" \t0XDeadBeef\n").unwrap(), "0xdeadbeef");
        assert_eq!(
            normalize_selector("\u{00a0}00000000\u{2003}").unwrap(),
            "0x00000000"
        );
    }

    #[test]
    fn normalize_selector_rejects_malformed_inputs() {
        for bad in [
            "",
            "0x",
            "abc",
            "0xa9059cb",
            "0xa9059cbb0",
            "0xzzzzzzzz",
            "a9059cbg",
            "0x a9059cbb",
            "0x0xa9059cbb",
            "éééé",
            "1234567é",
        ] {
            let err = normalize_selector(bad).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("invalid 4-byte selector"),
                "input {bad:?} produced unexpected error: {msg}"
            );
        }
    }

    #[test]
    fn printable_text_keeps_lines_and_loses_control_characters() {
        assert_eq!(printable("a\n\tb é 0x1f"), "a\n\tb é 0x1f");
        assert_eq!(
            printable("\u{1b}[2J\r\u{7}\u{7f}\u{9b}\0"),
            "\u{fffd}[2J\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}"
        );
    }
}
