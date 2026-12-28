use crate::util::{Reverted, http_client, parse_block_num, print_err, printable, rpc_call};
use anyhow::{Context, Result, bail};
use evm_re::proxy::ProxyInfo;
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use evm_store::AtlasStore;
use serde_json::json;
use std::collections::HashSet;
use std::path::PathBuf;

const EIP1967_BEACON_SLOT: &str =
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const EIP1967_ADMIN_SLOT: &str =
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const ZEPPELINOS_ADMIN_SLOT: &str =
    "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b";
const IMPLEMENTATION_SELECTOR: &str = "0x5c60da1b";
const MAX_PROXY_FOLLOW_DEPTH: usize = 4;

#[derive(clap::Args)]
pub struct Args {
    /// One or more addresses (0x...) on the chain of the node. A database holds one chain
    #[arg(required = true)]
    pub addresses: Vec<String>,
    // `--help` would print the value of the variable, which can have an API key in it.
    #[arg(
        long,
        env = "ETH_RPC_URL",
        hide_env_values = true,
        default_value = "http://127.0.0.1:8545"
    )]
    pub rpc: String,
    /// Block number, or `latest`, `safe`, `finalized` or `earliest`
    #[arg(long, default_value = "latest")]
    pub block: String,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Print full JSON analysis for each contract
    #[arg(long)]
    pub json: bool,
    /// Also fetch and store the implementation contract for detected proxies
    #[arg(long)]
    pub follow_proxy: bool,
}

fn normalize_address_arg(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("expected 40 hexadecimal characters (optionally prefixed with 0x)");
    }
    Ok(format!("0x{}", hex.to_ascii_lowercase()))
}

fn normalize_address_args(addresses: &[String]) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(addresses.len());
    for raw in addresses {
        let addr = normalize_address_arg(raw)
            .with_context(|| format!("invalid address argument: {raw:?}"))?;
        if seen.insert(addr.clone()) {
            normalized.push(addr);
        }
    }
    Ok(normalized)
}

fn is_zero_address_bytes(hex: &str) -> bool {
    !hex.is_empty() && hex.bytes().all(|b| b == b'0')
}

fn is_admin_slot(slot: &str) -> bool {
    slot.eq_ignore_ascii_case(EIP1967_ADMIN_SLOT)
        || slot.eq_ignore_ascii_case(ZEPPELINOS_ADMIN_SLOT)
}

/// Extract the low 20-byte address from an `eth_getStorageAt` word.
/// Accepts full 32-byte words as well as shorter/unpadded right-aligned hex values
/// (including odd-length quantities). Packed upper 12 bytes are ignored; a zero
/// low-20-byte address is rejected.
fn parse_storage_address(value: &str) -> Option<String> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    if raw.is_empty() || raw.len() > 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let padded = format!("{:0>64}", raw.to_ascii_lowercase());
    let low = &padded[24..];
    if is_zero_address_bytes(low) {
        return None;
    }
    Some(format!("0x{low}"))
}

/// Extract an ABI-encoded 20-byte address from an `eth_call` return value.
/// Requires exactly one 32-byte word with zeroed upper 12 bytes and rejects
/// zero/malformed data (including revert payloads).
fn parse_abi_address(value: &str) -> Option<String> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let (high, low) = raw.split_at(24);
    if !high.bytes().all(|b| b == b'0') || is_zero_address_bytes(low) {
        return None;
    }
    Some(format!("0x{}", low.to_ascii_lowercase()))
}

/// The implementation that a beacon names, or the beacon itself if it was asked and names none.
fn resolve_beacon_impl(
    client: &reqwest::blocking::Client,
    rpc: &str,
    beacon_addr: &str,
    block_tag: &str,
) -> Result<String> {
    let answer = rpc_call(
        client,
        rpc,
        "eth_call",
        json!([{"to": beacon_addr, "data": IMPLEMENTATION_SELECTOR}, block_tag]),
    );
    let named = match answer {
        Err(err) if err.is::<Reverted>() => None,
        answer => answer?.as_str().and_then(parse_abi_address),
    };
    Ok(named.unwrap_or_else(|| beacon_addr.to_string()))
}

/// An address that may be wrong is worse than none: it would replace the right one in the catalog.
fn implementation_not_known(addr: &str, err: &anyhow::Error) -> Option<String> {
    let err = printable(&format!("{err:#}"));
    print_err(format_args!(
        "warning: {addr}: its implementation is not known, because a request failed: {err}"
    ));
    None
}

/// The number of the block that `tag` stands for now. `None` if it has none that lasts: `pending`
/// is a block that can still change.
fn block_of_tag(client: &reqwest::blocking::Client, rpc: &str, tag: &str) -> Result<Option<u64>> {
    let number = match tag {
        "latest" => rpc_call(client, rpc, "eth_blockNumber", json!([]))?,
        "safe" | "finalized" | "earliest" => {
            rpc_call(client, rpc, "eth_getBlockByNumber", json!([tag, false]))?
                .get("number")
                .cloned()
                .unwrap_or_default()
        }
        _ => return Ok(None),
    };
    let number = number.as_str().and_then(parse_block_num);
    number.map(Some).context("the node sent no block number")
}

/// The chain that the node is on. Without it, the code of any network would be stored as mainnet's.
fn chain_of_node(client: &reqwest::blocking::Client, rpc: &str) -> Result<u64> {
    rpc_call(client, rpc, "eth_chainId", json!([]))?
        .as_str()
        .and_then(parse_block_num)
        .context("the node sent no chain ID")
}

struct Fetcher<'a> {
    client: &'a reqwest::blocking::Client,
    rpc: &'a str,
    store: &'a mut AtlasStore,
    /// The block to read, as the node takes it. A number if it is known, because a tag can stand for
    /// another block in the next request.
    block_tag: String,
    block_num: Option<u64>,
    json: bool,
    follow_proxy: bool,
}

impl Fetcher<'_> {
    /// Read `block` from now on, a number or a tag.
    fn set_block(&mut self, block: &str) {
        self.block_num = match parse_block_num(block) {
            Some(number) => Some(number),
            None => block_of_tag(self.client, self.rpc, block).unwrap_or_else(|err| {
                let err = printable(&format!("{err:#}"));
                print_err(format_args!(
                    "warning: failed to look up block {block:?}: {err}"
                ));
                None
            }),
        };
        self.block_tag = match self.block_num {
            Some(number) => format!("0x{number:x}"),
            None => block.to_string(),
        };
    }

    fn resolve_proxy_impl(&self, addr: &str, proxy: &ProxyInfo) -> Option<String> {
        if let Some(static_target) = &proxy.static_target {
            let normalized = static_target.to_ascii_lowercase();
            let raw = normalized
                .strip_prefix("0x")
                .or_else(|| normalized.strip_prefix("0X"))
                .unwrap_or(&normalized);
            if is_zero_address_bytes(raw) {
                return None;
            }
            return Some(normalized);
        }
        for slot in &proxy.slots_to_probe {
            // Admin slots hold the proxy admin, not an implementation address.
            if is_admin_slot(slot) {
                continue;
            }
            let value = match rpc_call(
                self.client,
                self.rpc,
                "eth_getStorageAt",
                json!([addr, slot, self.block_tag]),
            ) {
                Ok(value) => value,
                // The later slots only count if this one is empty.
                Err(err) => return implementation_not_known(addr, &err),
            };
            let Some(probed) = value.as_str().and_then(parse_storage_address) else {
                continue;
            };
            if slot.eq_ignore_ascii_case(EIP1967_BEACON_SLOT) {
                return resolve_beacon_impl(self.client, self.rpc, &probed, &self.block_tag)
                    .map_or_else(|err| implementation_not_known(addr, &err), Some);
            }
            return Some(probed);
        }
        None
    }

    fn fetch_one(&mut self, addr: &str) -> Result<Option<String>> {
        let code_hex = rpc_call(
            self.client,
            self.rpc,
            "eth_getCode",
            json!([addr, self.block_tag]),
        )?
        .as_str()
        .context("eth_getCode result was not a string")?
        .to_string();
        let bytes = decode_hex_bytecode(&code_hex)?;
        if bytes.is_empty() {
            print_err(format_args!(
                "{addr}: EOA or empty code at {}",
                self.block_tag
            ));
            return Ok(None);
        }

        // Analyze once and reuse the result for proxy probing and persistence.
        let (analysis, _, _) = analyze_bytecode(&bytes);
        let proxy_impl = self.resolve_proxy_impl(addr, &analysis.proxy);
        let compressed = zstd::stream::encode_all(bytes.as_slice(), 3)
            .context("zstd compression of runtime bytecode failed")?;
        self.store.upsert_preanalyzed(
            &analysis,
            &compressed,
            Some(addr),
            self.block_num,
            "rpc",
            proxy_impl.as_deref(),
        )?;
        if self.block_num.is_none() {
            print_err(format_args!(
                "warning: {addr}: stored without a block number, so it replaces any other code, \
                 even newer code"
            ));
        }
        if let Some((kept, Some(block))) = self.store.code_at(addr)?
            && kept != analysis.codehash
        {
            print_err(format_args!(
                "{addr}: the catalog keeps the code of block {block}, which is newer; \
                 use --codehash {} for the code fetched now",
                analysis.codehash
            ));
        }

        if self.json {
            crate::util::print(&format!("{}\n", serde_json::to_string_pretty(&analysis)?))?;
        } else {
            crate::util::print(&format!(
                "{} -> codehash={} len={}B insns={} blocks={} funcs={} events={} proxy={:?}{}\n",
                addr,
                &analysis.codehash[..14],
                analysis.raw_len,
                analysis.instruction_count,
                analysis.block_count,
                analysis.dispatch.functions.len(),
                analysis.dispatch.events.len(),
                analysis.proxy.kind,
                proxy_impl
                    .as_deref()
                    .map(|p| format!(" impl={p}"))
                    .unwrap_or_default()
            ))?;
        }
        Ok(proxy_impl)
    }

    fn follow_proxy(
        &mut self,
        impl_addr: Option<String>,
        visited: &mut HashSet<String>,
        depth: usize,
    ) -> Result<()> {
        if !self.follow_proxy || depth >= MAX_PROXY_FOLLOW_DEPTH {
            return Ok(());
        }
        let Some(impl_addr) = impl_addr else {
            return Ok(());
        };
        if !visited.insert(impl_addr.clone()) {
            return Ok(());
        }
        let next = self.fetch_one(&impl_addr)?;
        self.follow_proxy(next, visited, depth + 1)
    }
}

pub fn run(args: Args) -> Result<()> {
    let addresses = normalize_address_args(&args.addresses)?;
    let client = http_client()?;
    let chain_id =
        chain_of_node(&client, &args.rpc).context("failed to look up the chain of the node")?;
    let mut store = AtlasStore::open(&args.db)?.on_chain(chain_id)?;
    let mut fetcher = Fetcher {
        client: &client,
        rpc: &args.rpc,
        store: &mut store,
        block_tag: String::new(),
        block_num: None,
        json: args.json,
        follow_proxy: args.follow_proxy,
    };
    let mut visited = HashSet::new();
    for addr in addresses {
        if !visited.insert(addr.clone()) {
            continue;
        }
        // Again for each address: a long list takes hours, and nodes forget the state of old blocks.
        fetcher.set_block(&args.block);
        let impl_addr = fetcher.fetch_one(&addr)?;
        fetcher.follow_proxy(impl_addr, &mut visited, 0)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_address_arguments() {
        assert_eq!(
            normalize_address_arg(" 0XAbCdEf0123456789aBcDeF0123456789AbCdEf01\t").unwrap(),
            "0xabcdef0123456789abcdef0123456789abcdef01"
        );
        assert_eq!(
            normalize_address_arg("1111111111111111111111111111111111111111").unwrap(),
            "0x1111111111111111111111111111111111111111"
        );
        for bad in [
            "",
            "0x1234",
            "0x11111111111111111111111111111111111111111",
            "0x111111111111111111111111111111111111111g",
        ] {
            assert!(normalize_address_arg(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn normalizes_and_deduplicates_address_arguments() {
        let dupes = vec![
            " 0XAbCdEf0123456789aBcDeF0123456789AbCdEf01 ".to_string(),
            "0xabcdef0123456789abcdef0123456789abcdef01".to_string(),
            "abcdef0123456789abcdef0123456789abcdef01".to_string(),
        ];
        assert_eq!(
            normalize_address_args(&dupes).unwrap(),
            vec!["0xabcdef0123456789abcdef0123456789abcdef01".to_string()]
        );
    }

    #[test]
    fn parses_full_and_short_storage_words() {
        let addr = "0x1111111111111111111111111111111111111111";
        let full_word = format!("0x{:0>64}", &addr[2..]);
        assert_eq!(parse_storage_address(&full_word), Some(addr.to_string()));
        assert_eq!(
            parse_storage_address("0xc0ffee01"),
            Some(format!("0x{:0>40}", "c0ffee01"))
        );
        // Odd-length right-aligned quantity and uppercase 0X prefix.
        assert_eq!(
            parse_storage_address("0XABC"),
            Some(format!("0x{:0>40}", "abc"))
        );
        // Packed slot: non-zero upper 12 bytes still yield the low 20-byte address.
        let packed = format!("0xdeadbeefcafebabe01234567{}", &addr[2..]);
        assert_eq!(parse_storage_address(&packed), Some(addr.to_string()));
        // Non-zero upper bytes with a zero low-20-byte address are rejected.
        let packed_zero = format!("0xdeadbeefcafebabe01234567{}", "0".repeat(40));
        assert_eq!(parse_storage_address(&packed_zero), None);
        assert_eq!(parse_storage_address("0x0"), None);
        assert_eq!(parse_storage_address(&format!("0x{:0>64}", "")), None);
        assert_eq!(parse_storage_address(&format!("0x{:0>65}", "1")), None);
        assert_eq!(parse_storage_address("0xnothex"), None);
    }

    #[test]
    fn parses_abi_returned_addresses() {
        let addr = "0x2222222222222222222222222222222222222222";
        let word = format!("0x{:0>64}", &addr[2..]);
        assert_eq!(parse_abi_address(&word), Some(addr.to_string()));
        assert_eq!(
            parse_abi_address(&format!("0X{}", word[2..].to_ascii_uppercase())),
            Some(addr.to_string())
        );
        // Non-zero upper 12 bytes are malformed ABI encoding, not an address.
        let dirty_upper = format!("0xdeadbeefcafebabe01234567{}", &addr[2..]);
        assert_eq!(parse_abi_address(&dirty_upper), None);
        // Longer return data (e.g. revert payload) is rejected.
        assert_eq!(
            parse_abi_address(&format!("0x08c379a0{}", "0".repeat(64))),
            None
        );
        assert_eq!(parse_abi_address("0x0"), None);
        assert_eq!(parse_abi_address(&format!("0x{:0>64}", "")), None);
        assert_eq!(parse_abi_address(&format!("0x{:0>62}", "abcd")), None);
        assert_eq!(parse_abi_address("0x123"), None);
        assert_eq!(parse_abi_address(&format!("0x{:0>64}", "xyz")), None);
    }
}
