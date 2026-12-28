use evm_re::ContractAnalysis;
use evm_re::proxy::ProxyKind;
use evm_re::selector::{EventTopic, FunctionEntry, Mutability};
use evm_store::dataset::{ExportIndexedOptions, export_indexed_segment};
use evm_store::{AtlasStore, MAX_BYTECODE_LEN, StoreStats, normalize_address, normalize_hex_lower};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{SystemTime, UNIX_EPOCH};

const SELECTOR_TOTAL_SUPPLY: [u8; 4] = [0x18, 0x16, 0x0d, 0xdd];
const SELECTOR_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const SELECTOR_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SELECTOR_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const SELECTOR_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SELECTOR_UNKNOWN: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

const TRANSFER_TOPIC_HEX: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const APPROVAL_TOPIC_HEX: &str =
    "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "evm-atlas-store-edges-{}-{label}-{id}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn db_path(&self) -> PathBuf {
        self.path.join("store.sqlite")
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct BytecodeBuilder {
    code: Vec<u8>,
    labels: Vec<usize>,
    patches: Vec<(usize, usize)>,
}

impl BytecodeBuilder {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: Vec::new(),
            patches: Vec::new(),
        }
    }

    fn label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(usize::MAX);
        id
    }

    fn bind(&mut self, label: usize) {
        assert_eq!(self.labels[label], usize::MAX, "label bound twice");
        self.labels[label] = self.code.len();
    }

    fn push2(&mut self, label: usize) {
        self.code.push(0x61);
        self.patches.push((self.code.len(), label));
        self.code.extend_from_slice(&[0, 0]);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.patches {
            let target = self.labels[label];
            assert_ne!(target, usize::MAX, "unbound label");
            assert!(target <= u16::MAX as usize, "label offset exceeds PUSH2");
            self.code[pos..pos + 2].copy_from_slice(&(target as u16).to_be_bytes());
        }
        self.code
    }
}

/// Build a minimal Solidity-style dispatcher with one view function body per selector.
/// Each body optionally emits a single LOG1 with the supplied topic0.
fn build_dispatcher(selectors: &[[u8; 4]], topic0: Option<[u8; 32]>) -> Vec<u8> {
    let mut b = BytecodeBuilder::new();
    let revert = b.label();
    let body_labels: Vec<usize> = selectors.iter().map(|_| b.label()).collect();

    // CALLDATASIZE < 4 -> revert
    b.code.extend_from_slice(&[0x36, 0x60, 0x04, 0x10]);
    b.push2(revert);
    b.code.push(0x57);

    // selector = calldata[0..4]
    b.code.extend_from_slice(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);

    for (selector, body) in selectors.iter().zip(body_labels.iter()) {
        b.code.push(0x80); // DUP1
        b.code.push(0x63); // PUSH4
        b.code.extend_from_slice(selector);
        b.code.push(0x14); // EQ
        b.push2(*body);
        b.code.push(0x57); // JUMPI
    }

    // No selector matched: revert.
    b.code.extend_from_slice(&[0x5f, 0x5f, 0xfd]);

    for body in &body_labels {
        b.bind(*body);
        // Non-payable guard: CALLVALUE ISZERO PUSH2 ok JUMPI PUSH0 PUSH0 REVERT
        b.code.extend_from_slice(&[0x5b, 0x34, 0x15]);
        let ok = b.label();
        b.push2(ok);
        b.code.extend_from_slice(&[0x57, 0x5f, 0x5f, 0xfd]);
        b.bind(ok);
        b.code.push(0x5b); // JUMPDEST
        if let Some(topic) = topic0 {
            b.code.push(0x7f); // PUSH32
            b.code.extend_from_slice(&topic);
            b.code.extend_from_slice(&[0x5f, 0x5f, 0xa1]); // PUSH0 PUSH0 LOG1
        }
        // Read storage so mutability resolves to view, then STOP.
        b.code.extend_from_slice(&[0x5f, 0x54, 0x50, 0x00]);
    }

    b.bind(revert);
    b.code.extend_from_slice(&[0x5b, 0x5f, 0x5f, 0xfd]);
    b.finish()
}

fn topic_from_hex(hex: &str) -> [u8; 32] {
    evm_re::decode_hex_bytecode(hex)
        .unwrap()
        .try_into()
        .unwrap()
}

fn minimal_proxy_bytecode(target: [u8; 20]) -> Vec<u8> {
    let mut code = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    code.extend_from_slice(&target);
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    assert_eq!(code.len(), 45);
    code
}

fn large_runtime_bytecode() -> Vec<u8> {
    let mut code = Vec::with_capacity(24_576);
    while code.len() < 24_576 {
        code.extend_from_slice(&[0x60, 0x00]); // PUSH1 0x00
    }
    assert_eq!(code.len(), 24_576);
    code
}

fn assert_stats_eq(left: &StoreStats, right: &StoreStats) {
    assert_eq!(left.unique_bytecodes, right.unique_bytecodes);
    assert_eq!(left.total_addresses, right.total_addresses);
    assert_eq!(left.total_selector_rows, right.total_selector_rows);
    assert_eq!(left.unique_selectors, right.unique_selectors);
    assert_eq!(left.total_event_rows, right.total_event_rows);
    assert_eq!(
        left.verified_ground_truth_count,
        right.verified_ground_truth_count
    );
    assert_eq!(left.raw_bytecode_bytes, right.raw_bytecode_bytes);
    assert_eq!(
        left.compressed_bytecode_bytes,
        right.compressed_bytecode_bytes
    );
}

fn assert_analysis_eq(left: &ContractAnalysis, right: &ContractAnalysis) {
    assert_eq!(left.codehash, right.codehash);
    assert_eq!(left.raw_len, right.raw_len);
    assert_eq!(left.exec_len, right.exec_len);
    assert_eq!(left.instruction_count, right.instruction_count);
    assert_eq!(left.block_count, right.block_count);
    assert_eq!(left.valid_jumpdest_count, right.valid_jumpdest_count);
    assert_eq!(
        left.dynamic_jump_block_count,
        right.dynamic_jump_block_count
    );
    assert_eq!(left.metadata, right.metadata);
    assert_eq!(left.proxy, right.proxy);
    assert_eq!(left.dispatch, right.dispatch);
    assert_eq!(left.symbolic, right.symbolic);
}

#[test]
fn round_trips_bytecodes_through_sqlite_and_zstd() {
    let tmp = TempStoreDir::new("roundtrip");
    let db_path = tmp.db_path();

    let empty: Vec<u8> = Vec::new();
    let stop = vec![0x00u8];
    let erc20 = build_dispatcher(
        &[
            SELECTOR_TOTAL_SUPPLY,
            SELECTOR_BALANCE_OF,
            SELECTOR_TRANSFER,
            SELECTOR_APPROVE,
            SELECTOR_TRANSFER_FROM,
        ],
        Some(topic_from_hex(TRANSFER_TOPIC_HEX)),
    );
    let large = large_runtime_bytecode();

    let fixtures: [(&[u8], &str, u64); 4] = [
        (
            empty.as_slice(),
            "0x0000000000000000000000000000000000000001",
            10,
        ),
        (
            stop.as_slice(),
            "0x0000000000000000000000000000000000000002",
            11,
        ),
        (
            erc20.as_slice(),
            "0x0000000000000000000000000000000000000003",
            12,
        ),
        (
            large.as_slice(),
            "0x0000000000000000000000000000000000000004",
            13,
        ),
    ];

    let mut stored = Vec::new();
    let stats_before = {
        let mut store = AtlasStore::open(&db_path).unwrap();
        for (raw, addr, block) in &fixtures {
            let analysis = store
                .upsert_bytecode(raw, Some(addr), Some(*block), "test", None)
                .unwrap();
            stored.push((analysis.codehash.clone(), analysis, raw.to_vec(), *addr));
        }

        let stats = store.stats().unwrap();
        let expected_raw_bytes: u64 = fixtures.iter().map(|(raw, _, _)| raw.len() as u64).sum();
        assert_eq!(stats.unique_bytecodes, 4);
        assert_eq!(stats.total_addresses, 4);
        assert_eq!(stats.total_selector_rows, 5);
        assert_eq!(stats.unique_selectors, 5);
        assert_eq!(stats.total_event_rows, 1);
        assert_eq!(stats.verified_ground_truth_count, 0);
        assert_eq!(stats.raw_bytecode_bytes, expected_raw_bytes);
        assert!(stats.compressed_bytecode_bytes > 0);
        assert!(stats.compressed_bytecode_bytes < stats.raw_bytecode_bytes);
        assert_eq!(store.list_codehashes().unwrap().len(), 4);
        stats
    };

    let store = AtlasStore::open(&db_path).unwrap();
    assert_stats_eq(&stats_before, &store.stats().unwrap());
    assert_eq!(store.list_codehashes().unwrap().len(), 4);

    for (codehash, original_analysis, raw, addr) in &stored {
        let by_hash = store
            .get_by_codehash(codehash)
            .unwrap()
            .expect("stored codehash");
        assert_eq!(&by_hash.codehash, codehash);
        assert_eq!(&by_hash.raw_bytecode, raw);
        assert_analysis_eq(&by_hash.analysis, original_analysis);

        let by_addr = store.get_by_address(addr).unwrap().expect("stored address");
        assert_eq!(&by_addr.codehash, codehash);
        assert_eq!(&by_addr.raw_bytecode, raw);
        assert_analysis_eq(&by_addr.analysis, original_analysis);
    }
}

#[test]
fn deduplicates_clone_addresses_and_normalizes_case() {
    let mut store = AtlasStore::open_in_memory().unwrap();
    let code = build_dispatcher(&[SELECTOR_TOTAL_SUPPLY, SELECTOR_TRANSFER], None);
    let addresses = [
        "0xAbCdEf0000000000000000000000000000000001",
        "0xabcdef0000000000000000000000000000000002",
        "0x1234567890AbCdEf1234567890aBcDeF12345678",
        "0x0000000000000000000000000000000000000003",
        "0xDeAdBeEf00000000000000000000000000000004",
    ];

    let mut codehash = None;
    for (idx, addr) in addresses.iter().enumerate() {
        let analysis = store
            .upsert_bytecode(&code, Some(addr), Some(idx as u64), "test", None)
            .unwrap();
        match &codehash {
            Some(existing) => assert_eq!(&analysis.codehash, existing),
            None => codehash = Some(analysis.codehash.clone()),
        }
    }
    let codehash = codehash.unwrap();

    let stats = store.stats().unwrap();
    assert_eq!(stats.unique_bytecodes, 1);
    assert_eq!(stats.total_addresses, 5);
    assert_eq!(stats.total_selector_rows, 2);
    assert_eq!(stats.unique_selectors, 2);

    for addr in addresses {
        let stored = store.get_by_address(addr).unwrap().unwrap();
        assert_eq!(stored.codehash, codehash);
        assert_eq!(stored.raw_bytecode, code);

        let lower = addr.to_ascii_lowercase();
        let by_lower = store.get_by_address(&lower).unwrap().unwrap();
        assert_eq!(by_lower.codehash, codehash);

        let no_prefix_upper = addr.strip_prefix("0x").unwrap().to_ascii_uppercase();
        let by_upper = store.get_by_address(&no_prefix_upper).unwrap().unwrap();
        assert_eq!(by_upper.codehash, codehash);
    }

    assert!(
        store
            .get_by_address("0x0000000000000000000000000000000000009999")
            .unwrap()
            .is_none()
    );
    assert!(store.find_by_selector("0x18160ddd", 0).unwrap().is_empty());
    assert_eq!(store.find_by_selector("0x18160ddd", 1).unwrap().len(), 1);
    assert_eq!(store.find_by_selector("0x18160ddd", 10).unwrap().len(), 1);
    assert_eq!(store.find_by_selector("0x18160DDD", 10).unwrap().len(), 1);
}

#[test]
fn persists_proxy_implementation_updates_idempotently() {
    let tmp = TempStoreDir::new("proxy");
    let db_path = tmp.db_path();

    let clone_code = minimal_proxy_bytecode([0x11; 20]);
    let proxy_address = "0xAbCdEf0000000000000000000000000000000042";
    let proxy_impl_address = "0xAbCdEf0000000000000000000000000000000099";
    let expected_static_target = "0x1111111111111111111111111111111111111111";

    let analysis = {
        let mut store = AtlasStore::open(&db_path).unwrap();
        let analysis = store
            .upsert_bytecode(
                &clone_code,
                Some(proxy_address),
                Some(100),
                "test",
                Some(proxy_impl_address),
            )
            .unwrap();
        assert_eq!(analysis.proxy.kind, ProxyKind::Eip1167MinimalProxy);
        assert_eq!(
            analysis.proxy.static_target.as_deref(),
            Some(expected_static_target)
        );

        let stats_first = store.stats().unwrap();
        assert_eq!(stats_first.unique_bytecodes, 1);
        assert_eq!(stats_first.total_addresses, 1);
        assert_eq!(stats_first.raw_bytecode_bytes, 45);

        // Re-upsert the same bytecode under the same normalized address. Omitting the
        // proxy_impl_addr leaves the previously stored implementation intact.
        let relowered = proxy_address.to_ascii_lowercase();
        let analysis_again = store
            .upsert_bytecode(&clone_code, Some(&relowered), Some(250), "test", None)
            .unwrap();
        assert_analysis_eq(&analysis, &analysis_again);
        assert_stats_eq(&stats_first, &store.stats().unwrap());
        analysis
    };

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let address_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM addresses", [], |row| row.get(0))
            .unwrap();
        let bytecode_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM bytecodes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(address_rows, 1);
        assert_eq!(bytecode_rows, 1);

        let (address, codehash, block_number, source, proxy_impl): (
            String,
            String,
            Option<i64>,
            String,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT address, codehash, block_number, source, proxy_impl_addr FROM addresses",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(address, proxy_address.to_ascii_lowercase());
        assert_eq!(codehash, analysis.codehash);
        assert_eq!(block_number, Some(250));
        assert_eq!(source, "test");
        assert_eq!(
            proxy_impl.as_deref(),
            Some(proxy_impl_address.to_ascii_lowercase().as_str())
        );

        let (proxy_kind, proxy_static_addr, raw_len): (String, Option<String>, i64) = conn
            .query_row(
                "SELECT proxy_kind, proxy_static_addr, raw_len FROM bytecodes",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let expected_proxy_kind = serde_json::to_string(&ProxyKind::Eip1167MinimalProxy).unwrap();
        assert_eq!(proxy_kind, expected_proxy_kind.trim_matches('"'));
        assert_eq!(proxy_static_addr.as_deref(), Some(expected_static_target));
        assert_eq!(raw_len, 45);
    }

    let store = AtlasStore::open(&db_path).unwrap();
    let stored = store.get_by_address(proxy_address).unwrap().unwrap();
    assert_eq!(stored.codehash, analysis.codehash);
    assert_eq!(stored.raw_bytecode, clone_code);
    assert_eq!(stored.analysis.proxy.kind, ProxyKind::Eip1167MinimalProxy);
    assert_eq!(
        stored.analysis.proxy.static_target.as_deref(),
        Some(expected_static_target)
    );
    let stats = store.stats().unwrap();
    assert_eq!(stats.unique_bytecodes, 1);
    assert_eq!(stats.total_addresses, 1);
}

/// Clones share one codehash, so a list of contracts must not depend on how many there are.
#[test]
fn a_selector_lists_contracts_in_order_with_their_first_address() {
    let mut store = AtlasStore::open_in_memory().unwrap();
    let address = |n: u32| format!("0x{n:040x}");
    let mut expected = Vec::new();
    for n in 0..6u32 {
        let code = build_dispatcher(&[SELECTOR_TOTAL_SUPPLY, [0xaa, 0xbb, 0xcc, n as u8]], None);
        // The first one is on no address, and later addresses of the others sort before the first.
        let addresses = [100 + n, 50 + n, 200 + n, n];
        let known = if n == 0 { &[][..] } else { &addresses[..] };
        for (block, &at) in known.iter().enumerate() {
            let block = Some(block as u64);
            store
                .upsert_bytecode(&code, Some(&address(at)), block, "test", None)
                .unwrap();
        }
        let codehash = store
            .upsert_bytecode(&code, None, None, "test", None)
            .unwrap()
            .codehash;
        expected.push((
            codehash,
            known.first().map(|&at| address(at)).unwrap_or_default(),
        ));
    }
    expected.sort();
    for limit in 0..8 {
        let found = store.find_by_selector("0x18160ddd", limit).unwrap();
        assert_eq!(found, expected[..limit.min(6)], "limit {limit}");
    }
    assert_eq!(
        store.find_by_selector("0x18160ddd", usize::MAX).unwrap(),
        expected
    );
}

#[test]
fn indexes_shared_and_unique_selectors_with_limits() {
    let mut store = AtlasStore::open_in_memory().unwrap();
    let transfer_topic = topic_from_hex(TRANSFER_TOPIC_HEX);
    let approval_topic = topic_from_hex(APPROVAL_TOPIC_HEX);

    let bytecodes = [
        build_dispatcher(
            &[SELECTOR_TOTAL_SUPPLY, SELECTOR_TRANSFER],
            Some(transfer_topic),
        ),
        build_dispatcher(
            &[SELECTOR_TOTAL_SUPPLY, SELECTOR_BALANCE_OF],
            Some(transfer_topic),
        ),
        build_dispatcher(
            &[SELECTOR_TOTAL_SUPPLY, SELECTOR_APPROVE],
            Some(approval_topic),
        ),
        build_dispatcher(&[SELECTOR_UNKNOWN], None),
    ];
    let addresses = [
        "0x0000000000000000000000000000000000000010",
        "0x0000000000000000000000000000000000000020",
        "0x0000000000000000000000000000000000000030",
        "0x0000000000000000000000000000000000000040",
    ];

    let mut analyses = Vec::new();
    for (code, addr) in bytecodes.iter().zip(addresses.iter()) {
        analyses.push(
            store
                .upsert_bytecode(code, Some(addr), Some(1), "test", None)
                .unwrap(),
        );
    }

    for (analysis, expected_functions, expected_events) in [
        (&analyses[0], 2, 1),
        (&analyses[1], 2, 1),
        (&analyses[2], 2, 1),
        (&analyses[3], 1, 0),
    ] {
        assert_eq!(analysis.dispatch.functions.len(), expected_functions);
        assert_eq!(analysis.dispatch.events.len(), expected_events);
    }

    let stats = store.stats().unwrap();
    assert_eq!(stats.unique_bytecodes, 4);
    assert_eq!(stats.total_addresses, 4);
    assert_eq!(stats.total_selector_rows, 7);
    assert_eq!(stats.unique_selectors, 5);
    assert_eq!(stats.total_event_rows, 3);

    let common = "0x18160ddd";
    let found = store.find_by_selector(common, 100).unwrap();
    assert_eq!(found.len(), 3);

    let mut expected_hashes = vec![
        analyses[0].codehash.clone(),
        analyses[1].codehash.clone(),
        analyses[2].codehash.clone(),
    ];
    expected_hashes.sort();
    let mut found_hashes: Vec<String> = found.iter().map(|(ch, _)| ch.clone()).collect();
    found_hashes.sort();
    assert_eq!(found_hashes, expected_hashes);

    for (codehash, address) in &found {
        let expected_address = if *codehash == analyses[0].codehash {
            addresses[0]
        } else if *codehash == analyses[1].codehash {
            addresses[1]
        } else {
            assert_eq!(*codehash, analyses[2].codehash);
            addresses[2]
        };
        assert_eq!(address, expected_address);
    }

    assert_eq!(store.find_by_selector(common, 2).unwrap().len(), 2);
    assert_eq!(store.find_by_selector(common, 1).unwrap().len(), 1);
    assert!(store.find_by_selector(common, 0).unwrap().is_empty());
    assert_eq!(store.find_by_selector("0x18160DDD", 10).unwrap().len(), 3);
    assert!(store.find_by_selector("0x00000001", 10).unwrap().is_empty());

    let transfer_only = store.find_by_selector("0xa9059cbb", 10).unwrap();
    assert_eq!(
        transfer_only,
        vec![(analyses[0].codehash.clone(), addresses[0].to_string())]
    );
    let unknown_only = store.find_by_selector("0xdeadbeef", 10).unwrap();
    assert_eq!(
        unknown_only,
        vec![(analyses[3].codehash.clone(), addresses[3].to_string())]
    );
}

#[test]
fn preanalyzed_upsert_matches_upsert_bytecode() {
    let raw = build_dispatcher(
        &[SELECTOR_TOTAL_SUPPLY, SELECTOR_TRANSFER],
        Some(topic_from_hex(TRANSFER_TOPIC_HEX)),
    );
    let address = "0xAbCdEf0000000000000000000000000000000010";
    let proxy_impl = "0xAbCdEf0000000000000000000000000000000042";

    let mut analyzed_store = AtlasStore::open_in_memory().unwrap();
    let analysis_analyzed = analyzed_store
        .upsert_bytecode(&raw, Some(address), Some(77), "test", Some(proxy_impl))
        .unwrap();

    let mut preanalyzed_store = AtlasStore::open_in_memory().unwrap();
    let (analysis_pre, _, _) = evm_re::analyze_bytecode(&raw);
    let compressed = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
    preanalyzed_store
        .upsert_preanalyzed(
            &analysis_pre,
            &compressed,
            Some(address),
            Some(77),
            "test",
            Some(proxy_impl),
        )
        .unwrap();

    assert_analysis_eq(&analysis_analyzed, &analysis_pre);
    assert_stats_eq(
        &analyzed_store.stats().unwrap(),
        &preanalyzed_store.stats().unwrap(),
    );

    let stored_analyzed = analyzed_store
        .get_by_codehash(&analysis_analyzed.codehash)
        .unwrap()
        .unwrap();
    let stored_pre = preanalyzed_store
        .get_by_codehash(&analysis_pre.codehash)
        .unwrap()
        .unwrap();
    assert_eq!(stored_analyzed.codehash, stored_pre.codehash);
    assert_eq!(stored_analyzed.raw_bytecode, raw);
    assert_eq!(stored_pre.raw_bytecode, raw);
    assert_analysis_eq(&stored_analyzed.analysis, &stored_pre.analysis);

    let by_addr_analyzed = analyzed_store.get_by_address(address).unwrap().unwrap();
    let by_addr_pre = preanalyzed_store.get_by_address(address).unwrap().unwrap();
    assert_eq!(by_addr_analyzed.raw_bytecode, by_addr_pre.raw_bytecode);
    assert_eq!(by_addr_analyzed.codehash, by_addr_pre.codehash);
    assert_analysis_eq(&by_addr_analyzed.analysis, &by_addr_pre.analysis);

    for selector in ["0x18160ddd", "0xa9059cbb", "0xdeadbeef"] {
        assert_eq!(
            analyzed_store.find_by_selector(selector, 10).unwrap(),
            preanalyzed_store.find_by_selector(selector, 10).unwrap()
        );
    }
}

#[test]
fn creates_nested_directories_and_opens_fresh_empty_store() {
    let tmp = TempStoreDir::new("fresh");
    let db_path = tmp.path.join("nested").join("deeper").join("fresh.sqlite");
    assert!(!db_path.parent().unwrap().exists());

    {
        let store = AtlasStore::open(&db_path).unwrap();
        assert_empty_store(&store);
    }
    assert!(db_path.exists());

    let reopened = AtlasStore::open(&db_path).unwrap();
    assert_empty_store(&reopened);
}

fn assert_empty_store(store: &AtlasStore) {
    let stats = store.stats().unwrap();
    assert_eq!(stats.unique_bytecodes, 0);
    assert_eq!(stats.total_addresses, 0);
    assert_eq!(stats.total_selector_rows, 0);
    assert_eq!(stats.unique_selectors, 0);
    assert_eq!(stats.total_event_rows, 0);
    assert_eq!(stats.verified_ground_truth_count, 0);
    assert_eq!(stats.raw_bytecode_bytes, 0);
    assert_eq!(stats.compressed_bytecode_bytes, 0);

    let missing_hash = format!("0x{}", "0".repeat(64));
    assert!(store.get_by_codehash(&missing_hash).unwrap().is_none());
    assert!(
        store
            .get_by_address("0x0000000000000000000000000000000000000001")
            .unwrap()
            .is_none()
    );
    assert!(store.list_codehashes().unwrap().is_empty());
    assert!(store.find_by_selector("0x18160ddd", 10).unwrap().is_empty());
}

#[test]
fn normalizes_address_and_codehash_inputs_for_queries() {
    assert_eq!(normalize_hex_lower("  0XAbCd  "), "0xabcd");
    assert_eq!(normalize_hex_lower("ABCD"), "0xabcd");
    assert_eq!(normalize_hex_lower("0x"), "0x");
    assert_eq!(normalize_hex_lower(""), "0x");
    assert_eq!(normalize_address("  0xAbCd  "), "0xabcd");
    assert_eq!(normalize_address("ABCD"), "0xabcd");

    let mut store = AtlasStore::open_in_memory().unwrap();
    let code = build_dispatcher(&[SELECTOR_TOTAL_SUPPLY], None);
    let address = "0xAbCdEf0000000000000000000000000000000011";
    let analysis = store
        .upsert_bytecode(&code, Some(address), Some(1), "test", None)
        .unwrap();
    let codehash = analysis.codehash.clone();
    assert_eq!(store.list_codehashes().unwrap(), vec![codehash.clone()]);

    let codehash_queries = [
        codehash.clone(),
        codehash.to_ascii_uppercase(),
        format!("0X{}", codehash[2..].to_ascii_uppercase()),
        format!("  {}  ", codehash),
        codehash[2..].to_string(),
    ];
    for query in &codehash_queries {
        let stored = store
            .get_by_codehash(query)
            .unwrap()
            .expect("normalized codehash lookup");
        assert_eq!(stored.codehash, codehash);
        assert_eq!(stored.raw_bytecode, code);
    }

    let address_queries = [
        address.to_string(),
        address.to_ascii_lowercase(),
        format!("0X{}", address[2..].to_ascii_uppercase()),
        format!("  {}  ", address.to_ascii_lowercase()),
        address[2..].to_ascii_uppercase(),
    ];
    for query in &address_queries {
        let stored = store
            .get_by_address(query)
            .unwrap()
            .expect("normalized address lookup");
        assert_eq!(stored.codehash, codehash);
        assert_eq!(stored.raw_bytecode, code);
    }

    let selector_queries = [
        "0x18160ddd",
        "0x18160DDD",
        "0X18160DDD",
        "  0x18160ddd  ",
        "18160ddd",
    ];
    for selector in selector_queries {
        let found = store.find_by_selector(selector, 10).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, codehash);
    }

    let zero_hash = format!("0x{}", "0".repeat(64));
    for missing in ["", "not-a-hex-codehash", zero_hash.as_str()] {
        assert!(store.get_by_codehash(missing).unwrap().is_none());
    }
    for missing in [
        "",
        "not-an-address",
        "0x0000000000000000000000000000000000009999",
    ] {
        assert!(store.get_by_address(missing).unwrap().is_none());
    }
}

#[test]
fn stores_empty_and_special_character_source_strings() {
    let tmp = TempStoreDir::new("source");
    let db_path = tmp.db_path();
    let special_source =
        "  rpc 'quoted' \"double\" \\ backslash; -- DROP TABLE addresses; --\n\tends  ";
    let addr_empty = "0x00000000000000000000000000000000000000a1";
    let addr_special = "0x00000000000000000000000000000000000000b2";
    let code_empty = build_dispatcher(&[SELECTOR_TOTAL_SUPPLY], None);
    let code_special = build_dispatcher(&[SELECTOR_TRANSFER], None);

    {
        let mut store = AtlasStore::open(&db_path).unwrap();
        store
            .upsert_bytecode(&code_empty, Some(addr_empty), Some(5), "", None)
            .unwrap();
        store
            .upsert_bytecode(
                &code_special,
                Some(addr_special),
                Some(6),
                special_source,
                None,
            )
            .unwrap();
    }

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let stored_empty: String = conn
        .query_row(
            "SELECT source FROM addresses WHERE address = ?1",
            [addr_empty],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_empty, "");
    let stored_special: String = conn
        .query_row(
            "SELECT source FROM addresses WHERE address = ?1",
            [addr_special],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_special, special_source);

    drop(conn);
    let store = AtlasStore::open(&db_path).unwrap();
    assert_eq!(store.stats().unwrap().total_addresses, 2);
    assert_eq!(
        store
            .get_by_address(addr_empty)
            .unwrap()
            .unwrap()
            .raw_bytecode,
        code_empty
    );
    assert_eq!(
        store
            .get_by_address(addr_special)
            .unwrap()
            .unwrap()
            .raw_bytecode,
        code_special
    );
}

#[test]
fn updates_block_number_proxy_impl_and_codehash_on_reupsert() {
    let tmp = TempStoreDir::new("reupsert");
    let db_path = tmp.db_path();
    let address = "0xAbCdEf0000000000000000000000000000000011";
    let impl_one = "0x00000000000000000000000000000000000000Aa";
    let impl_two = "0x00000000000000000000000000000000000000bB";
    let code_a = build_dispatcher(&[SELECTOR_TOTAL_SUPPLY], None);
    let code_b = build_dispatcher(
        &[SELECTOR_BALANCE_OF],
        Some(topic_from_hex(TRANSFER_TOPIC_HEX)),
    );

    let mut store = AtlasStore::open(&db_path).unwrap();
    let analysis_a = store
        .upsert_bytecode(&code_a, Some(address), None, "rpc", Some(impl_one))
        .unwrap();

    let read_address_row = || -> (String, String, Option<i64>, String, Option<String>) {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.query_row(
            "SELECT address, codehash, block_number, source, proxy_impl_addr FROM addresses",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap()
    };

    let row = read_address_row();
    assert_eq!(row.0, address.to_ascii_lowercase());
    assert_eq!(row.1, analysis_a.codehash);
    assert_eq!(row.2, None);
    assert_eq!(row.3, "rpc");
    assert_eq!(row.4, Some(impl_one.to_ascii_lowercase()));

    // Re-upsert with a different case for the address and a new block/implementation.
    let analysis_a_again = store
        .upsert_bytecode(
            &code_a,
            Some(&address.to_ascii_lowercase()),
            Some(42),
            "ignored-on-conflict",
            Some(impl_two),
        )
        .unwrap();
    assert_analysis_eq(&analysis_a, &analysis_a_again);
    let row = read_address_row();
    assert_eq!(row.2, Some(42));
    assert_eq!(row.4, Some(impl_two.to_ascii_lowercase()));
    // lib.rs does not update `source` on address conflict; record the current behavior.
    assert_eq!(row.3, "rpc");

    // Omitted block number and proxy implementation preserve existing non-null values.
    store
        .upsert_bytecode(&code_a, Some(address), None, "rpc", None)
        .unwrap();
    let row = read_address_row();
    assert_eq!(row.2, Some(42));
    assert_eq!(row.4, Some(impl_two.to_ascii_lowercase()));

    // A new explicit block number updates while omitted proxy implementation is preserved.
    store
        .upsert_bytecode(&code_a, Some(address), Some(99), "rpc", None)
        .unwrap();
    let row = read_address_row();
    assert_eq!(row.2, Some(99));
    assert_eq!(row.4, Some(impl_two.to_ascii_lowercase()));

    // Re-linking the same normalized address to a different codehash updates only the codehash.
    let analysis_b = store
        .upsert_bytecode(&code_b, Some(address), None, "rpc", None)
        .unwrap();
    assert_ne!(analysis_b.codehash, analysis_a.codehash);
    let row = read_address_row();
    assert_eq!(row.1, analysis_b.codehash);
    assert_eq!(row.2, Some(99));
    assert_eq!(row.4, Some(impl_two.to_ascii_lowercase()));

    let stats = store.stats().unwrap();
    assert_eq!(stats.unique_bytecodes, 2);
    assert_eq!(stats.total_addresses, 1);
    assert_eq!(stats.total_selector_rows, 2);
    assert_eq!(stats.unique_selectors, 2);
    assert_eq!(stats.total_event_rows, 1);
    assert_eq!(
        store.get_by_address(address).unwrap().unwrap().codehash,
        analysis_b.codehash
    );
    let old = store
        .get_by_codehash(&analysis_a.codehash)
        .unwrap()
        .expect("old codehash remains stored");
    assert_eq!(old.raw_bytecode, code_a);
}

type Link = (String, Option<i64>, String, Option<String>);

/// Codehash, block, source, and implementation of the only address in a catalog.
fn only_link(db_path: &Path) -> Link {
    rusqlite::Connection::open(db_path)
        .unwrap()
        .query_row(
            "SELECT codehash, block_number, source, proxy_impl_addr FROM addresses",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
}

#[test]
fn the_newest_block_decides_in_every_order() {
    let address = "0x00000000000000000000000000000000000000d1";
    // The first code comes back at the end, as after a delegation that was withdrawn.
    let rows: [(u8, u64); 4] = [(1, 10), (2, 20), (3, 30), (1, 40)];
    let mut orders = 0;
    for order in 0..4usize.pow(4) {
        let picks: Vec<usize> = (0..4).map(|i| order / 4usize.pow(i) % 4).collect();
        if (0..4).any(|i| !picks.contains(&i)) {
            continue;
        }
        orders += 1;
        let tmp = TempStoreDir::new("block-order");
        let mut store = AtlasStore::open(&tmp.db_path()).unwrap();
        let mut newest = 0;
        for i in picks {
            let (code, block) = rows[i];
            store
                .upsert_bytecode(
                    &[0x60, code, 0x00],
                    Some(address),
                    Some(block),
                    "test",
                    None,
                )
                .unwrap();
            // It holds after every row, not only at the end.
            newest = newest.max(i);
            let (code, block) = rows[newest];
            let expected = evm_re::keccak256_hex(&[0x60, code, 0x00]);
            assert_eq!(
                store.code_at(address).unwrap(),
                Some((expected, Some(block)))
            );
        }
        // Superseded code stays available by its hash.
        assert_eq!(store.stats().unwrap().unique_bytecodes, 3);
    }
    assert_eq!(orders, 24);
}

#[test]
fn source_and_implementation_belong_to_the_stored_code() {
    let tmp = TempStoreDir::new("link-facts");
    let db_path = tmp.db_path();
    let mut store = AtlasStore::open(&db_path).unwrap();
    let address = "0x00000000000000000000000000000000000000d2";
    let (one, two) = (
        "0x00000000000000000000000000000000000000a1".to_string(),
        "0x00000000000000000000000000000000000000a2".to_string(),
    );
    let hash = |code: u8| evm_re::keccak256_hex(&[0x60, code, 0x00]);
    let mut link = |code: u8, block, source, implementation: Option<&String>| {
        let implementation = implementation.map(String::as_str);
        store
            .upsert_bytecode(
                &[0x60, code, 0x00],
                Some(address),
                block,
                source,
                implementation,
            )
            .unwrap();
        only_link(&db_path)
    };

    let first = (hash(1), Some(20), "xatu".to_string(), Some(one.clone()));
    assert_eq!(link(1, Some(20), "xatu", Some(&one)), first);
    // An older row changes nothing, not even the implementation.
    assert_eq!(link(2, Some(19), "rpc", Some(&two)), first);
    assert_eq!(link(1, Some(19), "rpc", Some(&two)), first);
    // The same code later: the implementation stays until another one is known.
    let later = (hash(1), Some(30), "xatu".to_string(), Some(one.clone()));
    assert_eq!(link(1, Some(30), "rpc", None), later);
    // Other code in a later block has its own source, and no implementation if none is given.
    let other = (hash(2), Some(31), "rpc".to_string(), None);
    assert_eq!(link(2, Some(31), "rpc", None), other);
    // In the same block, the last row counts.
    let same = (hash(1), Some(31), "xatu".to_string(), Some(two.clone()));
    assert_eq!(link(1, Some(31), "xatu", Some(&two)), same);
    // Without a block, a row cannot be older. It replaces the code and its source.
    let (codehash, _, source, _) = link(2, None, "sourcify", None);
    assert_eq!((codehash, source), (hash(2), "sourcify".to_string()));
}

#[test]
fn rows_that_no_export_could_hold_are_refused_as_a_whole() {
    let mut store = AtlasStore::open_in_memory().unwrap();
    let good = "0x00000000000000000000000000000000000000d3";
    let code = [0x60, 0x01, 0x00];
    let short = &good[..41];
    let long = format!("{good}0");
    for (address, block, implementation) in [
        ("hello", Some(1), None),
        ("", Some(1), None),
        (short, Some(1), None),
        (long.as_str(), Some(1), None),
        (good, Some(1), Some("hello")),
        (good, Some(1), Some("")),
        (good, Some(1 << 63), None),
        (good, Some(u64::MAX), None),
    ] {
        store
            .upsert_bytecode(&code, Some(address), block, "test", implementation)
            .unwrap_err();
        let stats = store.stats().unwrap();
        assert_eq!((stats.unique_bytecodes, stats.total_addresses), (0, 0));
    }

    // Every form that worked before still does.
    let mixed = " 0X00000000000000000000000000000000000000D3\n";
    for address in [good, &good[2..], mixed] {
        let block = Some(i64::MAX as u64);
        store
            .upsert_bytecode(&code, Some(address), block, "test", Some(mixed))
            .unwrap();
        assert_eq!(store.code_at(good).unwrap().unwrap().1, block);
    }
    assert_eq!(store.stats().unwrap().total_addresses, 1);
}

#[test]
fn a_catalog_holds_the_addresses_of_one_chain() {
    let (one, two) = (
        "0x00000000000000000000000000000000000000e1",
        "0x00000000000000000000000000000000000000e2",
    );
    let dir = TempStoreDir::new("one-chain");
    let path = dir.db_path();
    let open = || AtlasStore::open(&path).unwrap();
    let add = |store: &mut AtlasStore, code: u8, address: Option<&str>| {
        store.upsert_bytecode(&[0x60, code, 0x00], address, Some(7), "rpc", None)
    };
    for invalid in [0, 1 << 63, u64::MAX] {
        assert!(open().on_chain(invalid).is_err(), "{invalid}");
    }

    // Bytecode alone is on no chain, so the catalog is still open to all of them.
    let mut mainnet = open().on_chain(1).unwrap();
    add(&mut mainnet, 1, None).unwrap();
    assert_eq!(mainnet.progress_report().unwrap().chain_id, 1);
    let mut other = open().on_chain(10).unwrap();
    add(&mut other, 2, Some(one)).unwrap();
    add(&mut other, 2, Some(two)).unwrap();

    // This connection was opened before the first address came. Nothing of the row is stored.
    let err = add(&mut mainnet, 3, Some(one)).unwrap_err().to_string();
    assert!(err.contains("chain 10, not of chain 1"), "{err}");
    let err = add(&mut open(), 3, Some(one)).unwrap_err().to_string();
    assert!(err.contains("chain 10, not of chain 1"), "{err}");
    assert!(open().on_chain(1).is_err());
    let stats = open().stats().unwrap();
    assert_eq!((stats.unique_bytecodes, stats.total_addresses), (2, 2));

    // What the catalog says about its addresses names their chain.
    let reader = AtlasStore::open_existing(&path).unwrap();
    assert_eq!(reader.progress_report().unwrap().chain_id, 10);
    for (chain_id, rows) in [(10, 2), (1, 0)] {
        let options = ExportIndexedOptions {
            chain_id,
            ..Default::default()
        };
        let out = dir.path.join(format!("{chain_id}.ndjson"));
        let entry = export_indexed_segment(&reader, &out, &options).unwrap();
        assert_eq!(entry.row_count, rows, "chain {chain_id}");
    }
}

/// Neither SQLite nor the compressed code has a checksum.
#[test]
fn damaged_code_is_an_error_until_the_contract_is_added_again() {
    let dir = TempStoreDir::new("damaged");
    let mut store = AtlasStore::open(&dir.db_path()).unwrap();
    let code = build_dispatcher(&[SELECTOR_TOTAL_SUPPLY, SELECTOR_TRANSFER], None);
    let address = "0x00000000000000000000000000000000000000d4";
    let add = |store: &mut AtlasStore| {
        let added = store.upsert_bytecode(&code, Some(address), Some(1), "rpc", None);
        added.unwrap().codehash
    };
    let codehash = add(&mut store);
    let conn = rusqlite::Connection::open(dir.db_path()).unwrap();
    let blob: Vec<u8> = conn
        .query_row("SELECT bytecode_zstd FROM bytecodes", [], |r| r.get(0))
        .unwrap();
    let set = |blob: &[u8]| {
        let changed = conn.execute(
            "UPDATE bytecodes SET bytecode_zstd = ?1, raw_len = 7",
            [blob],
        );
        assert_eq!(changed.unwrap(), 1);
    };

    let mut silent = 0;
    for bit in 0..blob.len() * 8 {
        let mut damaged = blob.clone();
        damaged[bit / 8] ^= 1 << (bit % 8);
        // Some bits of a frame are unused.
        let decoded = zstd::stream::decode_all(damaged.as_slice()).ok();
        let harmless = decoded.as_ref() == Some(&code);
        silent += u32::from(decoded.is_some() && !harmless);
        set(&damaged);
        let read = [
            store.bytecode_by_codehash(&codehash),
            store.bytecode_by_address(address),
            store
                .get_by_codehash(&codehash)
                .map(|stored| stored.map(|s| s.raw_bytecode)),
        ];
        for read in read {
            match read {
                Ok(stored) => assert!(harmless && stored.as_ref() == Some(&code), "bit {bit}"),
                Err(err) => {
                    assert!(!harmless, "bit {bit}");
                    let err = format!("{err:#}");
                    assert!(
                        err.contains(&codehash) && err.contains("is damaged"),
                        "{err}"
                    );
                }
            }
        }
    }
    assert!(silent > 100, "only {silent} changes give other code");

    set(&blob[..5]);
    assert!(store.bytecode_by_codehash(&codehash).is_err());
    assert_eq!(add(&mut store), codehash);
    assert_eq!(
        store.bytecode_by_codehash(&codehash).unwrap(),
        Some(code.clone())
    );
    let stats = store.stats().unwrap();
    assert_eq!(stats.raw_bytecode_bytes, code.len() as u64);
}

/// A few kB in a catalog can stand for any number of GB, and the hash is known only at the end.
#[test]
fn stored_code_is_not_decompressed_beyond_the_largest_size() {
    let dir = TempStoreDir::new("expands");
    let mut store = AtlasStore::open(&dir.db_path()).unwrap();
    let mut analysis = store
        .upsert_bytecode(&[0x60, 0x80], None, None, "rpc", None)
        .unwrap();
    let conn = rusqlite::Connection::open(dir.db_path()).unwrap();
    let zeros = std::io::repeat(0).take(8 * MAX_BYTECODE_LEN as u64);
    let mut blob = zstd::stream::encode_all(zeros, 3).unwrap();
    assert!(blob.len() < 16_384);
    // Without its end, reading everything would be another error.
    blob.truncate(blob.len() - 1);
    conn.execute("UPDATE bytecodes SET bytecode_zstd = ?1", [&blob])
        .unwrap();
    let err = store.bytecode_by_codehash(&analysis.codehash).unwrap_err();
    assert!(format!("{err:#}").contains("it has more than"), "{err:#}");

    // What could not be read again is not stored.
    let blob = zstd::stream::encode_all([0x60, 0x80].as_slice(), 3).unwrap();
    analysis.raw_len = MAX_BYTECODE_LEN;
    store
        .upsert_preanalyzed(&analysis, &blob, None, None, "rpc", None)
        .unwrap();
    analysis.raw_len += 1;
    let err = store
        .upsert_preanalyzed(&analysis, &blob, None, None, "rpc", None)
        .unwrap_err();
    assert!(err.to_string().contains("a catalog takes at most"), "{err}");
}

#[test]
fn handles_addressless_bytecodes() {
    let mut store = AtlasStore::open_in_memory().unwrap();
    let code = build_dispatcher(&[SELECTOR_TOTAL_SUPPLY], None);
    let analysis = store
        .upsert_bytecode(&code, None, Some(123), "", None)
        .unwrap();

    let stats = store.stats().unwrap();
    assert_eq!(stats.unique_bytecodes, 1);
    assert_eq!(stats.total_addresses, 0);
    assert_eq!(stats.total_selector_rows, 1);
    assert_eq!(stats.unique_selectors, 1);
    assert_eq!(stats.total_event_rows, 0);

    let stored = store.get_by_codehash(&analysis.codehash).unwrap().unwrap();
    assert_eq!(stored.raw_bytecode, code);
    assert_eq!(
        store.find_by_selector("0x18160ddd", 10).unwrap(),
        vec![(analysis.codehash.clone(), String::new())]
    );
    assert!(
        store
            .get_by_address("0x0000000000000000000000000000000000000000")
            .unwrap()
            .is_none()
    );

    let address = "0x00000000000000000000000000000000000000c3";
    store
        .upsert_bytecode(&code, Some(address), None, "later", None)
        .unwrap();
    let stats = store.stats().unwrap();
    assert_eq!(stats.unique_bytecodes, 1);
    assert_eq!(stats.total_addresses, 1);
    assert_eq!(
        store.find_by_selector("0x18160ddd", 10).unwrap(),
        vec![(analysis.codehash.clone(), address.to_string())]
    );
}

#[test]
fn preanalyzed_reupsert_refreshes_analysis_and_index_rows() {
    let raw = build_dispatcher(
        &[SELECTOR_TOTAL_SUPPLY, SELECTOR_TRANSFER],
        Some(topic_from_hex(TRANSFER_TOPIC_HEX)),
    );
    let (analysis, _, _) = evm_re::analyze_bytecode(&raw);
    let compressed = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
    let address = "0x00000000000000000000000000000000000000d4";
    let replacement_topic = format!("0x{}", "ab".repeat(32));

    let mut store = AtlasStore::open_in_memory().unwrap();
    store
        .upsert_preanalyzed(&analysis, &compressed, None, None, "", None)
        .unwrap();
    let initial = store.stats().unwrap();
    assert_eq!(initial.unique_bytecodes, 1);
    assert_eq!(initial.total_addresses, 0);
    assert_eq!(initial.total_selector_rows, 2);
    assert_eq!(initial.unique_selectors, 2);
    assert_eq!(initial.total_event_rows, 1);

    let mut updated = analysis.clone();
    updated
        .dispatch
        .functions
        .retain(|f| f.selector != "0x18160ddd");
    updated.dispatch.functions.push(FunctionEntry {
        selector: "0x11111111".to_string(),
        entry_pc: 999,
        mutability: Mutability::Pure,
        has_nonpayable_guard: false,
        reachable_blocks: 1,
        has_dynamic_jumps: false,
    });
    updated.dispatch.events = vec![EventTopic {
        topic0: replacement_topic,
        log_arity: 2,
        pc: 123,
    }];

    store
        .upsert_preanalyzed(
            &updated,
            &compressed,
            Some(address),
            Some(7),
            "reanalyzed",
            None,
        )
        .unwrap();

    let stats = store.stats().unwrap();
    assert_eq!(stats.unique_bytecodes, 1);
    assert_eq!(stats.total_addresses, 1);
    assert_eq!(stats.total_selector_rows, 2);
    assert_eq!(stats.unique_selectors, 2);
    assert_eq!(stats.total_event_rows, 1);

    assert!(store.find_by_selector("0x18160ddd", 10).unwrap().is_empty());
    assert_eq!(
        store.find_by_selector("0xa9059cbb", 10).unwrap(),
        vec![(analysis.codehash.clone(), address.to_string())]
    );
    assert_eq!(
        store.find_by_selector("0x11111111", 10).unwrap(),
        vec![(analysis.codehash.clone(), address.to_string())]
    );

    let stored = store.get_by_codehash(&analysis.codehash).unwrap().unwrap();
    assert_eq!(stored.raw_bytecode, raw);
    assert_analysis_eq(&stored.analysis, &updated);
}

/// ERC-404 tokens log `Transfer` with three topics, as ERC-20 does, and with four, as ERC-721 does.
#[test]
fn an_event_with_two_numbers_of_topics_can_be_stored() {
    let raw = build_dispatcher(
        &[SELECTOR_TRANSFER],
        Some(topic_from_hex(TRANSFER_TOPIC_HEX)),
    );
    let (mut analysis, _, _) = evm_re::analyze_bytecode(&raw);
    let first = analysis.dispatch.events[0].clone();
    analysis.dispatch.events.push(EventTopic {
        log_arity: first.log_arity + 1,
        pc: first.pc + 1,
        ..first
    });
    let compressed = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();

    let mut store = AtlasStore::open_in_memory().unwrap();
    // A second time as well, since the rows of the first one are replaced.
    for _ in 0..2 {
        store
            .upsert_preanalyzed(&analysis, &compressed, None, None, "", None)
            .unwrap();
        assert_eq!(store.stats().unwrap().total_event_rows, 1);
        let stored = store.get_by_codehash(&analysis.codehash).unwrap().unwrap();
        assert_analysis_eq(&stored.analysis, &analysis);
    }
}

/// All rows of a table except its times, in a fixed order.
fn rows_of(db_path: &Path, table: &str) -> Vec<String> {
    let conn = rusqlite::Connection::open(db_path).unwrap();
    let mut stmt = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
    let names: Vec<String> = stmt.column_names().iter().map(|n| n.to_string()).collect();
    let mut rows: Vec<String> = stmt
        .query_map([], |row| {
            let mut text = String::new();
            for (i, name) in names
                .iter()
                .enumerate()
                .filter(|(_, n)| !n.ends_with("_at"))
            {
                text += &format!("{name}={:?} ", row.get_ref(i)?);
            }
            Ok(text)
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    rows.sort();
    rows
}

#[test]
fn analyzing_again_leaves_the_rows_of_a_new_catalog() {
    let mut code = build_dispatcher(
        &[SELECTOR_TOTAL_SUPPLY, SELECTOR_TRANSFER],
        Some(topic_from_hex(TRANSFER_TOPIC_HEX)),
    );
    code.push(0xfe);
    code.extend([0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0, 8, 28, 0, 10]);
    // Another contract with the same selector and event. Nothing may happen to it.
    let mut other = code.clone();
    let at = other.len() - 3;
    other[at] = 27;
    let pack = |code: &[u8]| zstd::stream::encode_all(code, 3).unwrap();
    let right = evm_re::analyze_bytecode(&code).0;
    assert!(right.metadata.as_ref().unwrap().compiler_version.is_some());

    let new = TempStoreDir::new("analyzed-once");
    let mut store = AtlasStore::open(&new.db_path()).unwrap();
    for code in [&other, &code] {
        store.upsert_bytecode(code, None, None, "", None).unwrap();
    }

    // What is stored for the first contract is wrong in every column.
    let mut wrong = evm_re::analyze_bytecode(&minimal_proxy_bytecode([7; 20])).0;
    wrong.codehash = right.codehash.clone();
    wrong.dispatch = evm_re::analyze_bytecode(&build_dispatcher(
        &[SELECTOR_TOTAL_SUPPLY, SELECTOR_APPROVE, SELECTOR_UNKNOWN],
        None,
    ))
    .0
    .dispatch;
    let again = TempStoreDir::new("analyzed-again");
    let mut store = AtlasStore::open(&again.db_path()).unwrap();
    store.upsert_bytecode(&other, None, None, "", None).unwrap();
    store
        .upsert_preanalyzed(&wrong, &pack(&[0x00]), None, None, "", None)
        .unwrap();
    for table in ["bytecodes", "selectors", "events"] {
        assert_ne!(
            rows_of(&again.db_path(), table),
            rows_of(&new.db_path(), table)
        );
    }
    let conn = rusqlite::Connection::open(again.db_path()).unwrap();
    conn.execute(
        "UPDATE bytecodes SET analyzed_at = '2000-01-01 00:00:00'",
        [],
    )
    .unwrap();

    store
        .upsert_preanalyzed(&right, &pack(&code), None, None, "", None)
        .unwrap();
    for table in ["bytecodes", "selectors", "events"] {
        assert_eq!(
            rows_of(&again.db_path(), table),
            rows_of(&new.db_path(), table)
        );
    }
    let analyzed_now: Vec<String> = conn
        .prepare("SELECT codehash FROM bytecodes WHERE analyzed_at > '2001'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(analyzed_now, [right.codehash]);
}

#[test]
fn concurrent_readers_observe_consistent_wal_database() {
    let tmp = TempStoreDir::new("concurrent");
    let db_path = tmp.db_path();
    let code_a = build_dispatcher(
        &[SELECTOR_TOTAL_SUPPLY, SELECTOR_TRANSFER],
        Some(topic_from_hex(TRANSFER_TOPIC_HEX)),
    );
    let code_b = build_dispatcher(&[SELECTOR_TOTAL_SUPPLY], None);
    let address_a = "0x00000000000000000000000000000000000000e5";
    let address_b = "0x00000000000000000000000000000000000000f6";

    let mut writer = AtlasStore::open(&db_path).unwrap();
    let analysis_a = writer
        .upsert_bytecode(&code_a, Some(address_a), Some(10), "test", None)
        .unwrap();
    let analysis_b = writer
        .upsert_bytecode(&code_b, Some(address_b), Some(11), "test", None)
        .unwrap();
    let expected_stats = writer.stats().unwrap();
    assert_eq!(expected_stats.unique_bytecodes, 2);
    assert_eq!(expected_stats.total_addresses, 2);

    let journal_mode: String = rusqlite::Connection::open(&db_path)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let readers: Vec<AtlasStore> = (0..4)
        .map(|_| AtlasStore::open(&db_path).unwrap())
        .collect();
    let barrier = Arc::new(Barrier::new(readers.len()));
    let mut threads = Vec::new();
    for reader in readers {
        let barrier = Arc::clone(&barrier);
        let expected_stats = expected_stats.clone();
        let codehash_a = analysis_a.codehash.clone();
        let codehash_b = analysis_b.codehash.clone();
        let raw_a = code_a.clone();
        let raw_b = code_b.clone();
        let address_a = address_a.to_string();
        let address_b = address_b.to_string();
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            for _ in 0..25 {
                assert_stats_eq(&reader.stats().unwrap(), &expected_stats);
                let mut hashes = reader.list_codehashes().unwrap();
                hashes.sort();
                let mut expected_hashes = vec![codehash_a.clone(), codehash_b.clone()];
                expected_hashes.sort();
                assert_eq!(hashes, expected_hashes);

                let by_upper_hash = reader
                    .get_by_codehash(&codehash_a.to_ascii_uppercase())
                    .unwrap()
                    .expect("uppercase codehash lookup");
                assert_eq!(by_upper_hash.codehash, codehash_a);
                assert_eq!(by_upper_hash.raw_bytecode, raw_a);

                let by_upper_addr = reader
                    .get_by_address(&address_b.to_ascii_uppercase())
                    .unwrap()
                    .expect("uppercase address lookup");
                assert_eq!(by_upper_addr.codehash, codehash_b);
                assert_eq!(by_upper_addr.raw_bytecode, raw_b);

                let shared = reader.find_by_selector("0x18160DDD", 10).unwrap();
                assert_eq!(shared.len(), 2);
                assert!(reader.find_by_selector("0x18160ddd", 0).unwrap().is_empty());
                let unique = reader.find_by_selector("0xa9059cbb", 10).unwrap();
                assert_eq!(unique, vec![(codehash_a.clone(), address_a.clone())]);
            }
        }));
    }
    for thread in threads {
        thread
            .join()
            .expect("reader thread completed without panic");
    }

    assert_stats_eq(&writer.stats().unwrap(), &expected_stats);
    let code_c = [0x00u8];
    writer
        .upsert_bytecode(&code_c, Some(address_a), Some(12), "test", None)
        .unwrap();
    assert_eq!(writer.stats().unwrap().unique_bytecodes, 3);
}

#[test]
fn queries_are_deterministic_and_drop_removes_temp_directories() {
    let tmp = TempStoreDir::new("deterministic");
    let dir_path = tmp.path.clone();
    let db_path = tmp.db_path();
    let bytecodes = [
        build_dispatcher(&[SELECTOR_TOTAL_SUPPLY, SELECTOR_TRANSFER], None),
        build_dispatcher(&[SELECTOR_TOTAL_SUPPLY, SELECTOR_APPROVE], None),
        build_dispatcher(&[SELECTOR_BALANCE_OF], None),
    ];
    let addresses = [
        "0x0000000000000000000000000000000000000101",
        "0x0000000000000000000000000000000000000102",
        "0x0000000000000000000000000000000000000103",
    ];

    let (first_hashes, first_common, first_stats) = {
        let mut store = AtlasStore::open(&db_path).unwrap();
        for (code, address) in bytecodes.iter().zip(addresses.iter()) {
            store
                .upsert_bytecode(code, Some(address), Some(1), "test", None)
                .unwrap();
        }
        let first_hashes = store.list_codehashes().unwrap();
        let first_common = store.find_by_selector("0x18160ddd", 100).unwrap();
        let first_stats = store.stats().unwrap();
        assert_eq!(first_hashes.len(), 3);
        assert_eq!(first_common.len(), 2);
        for _ in 0..10 {
            assert_eq!(store.list_codehashes().unwrap(), first_hashes);
            assert_eq!(
                store.find_by_selector("0x18160ddd", 100).unwrap(),
                first_common
            );
            assert_eq!(store.find_by_selector("0x18160ddd", 2).unwrap().len(), 2);
            assert_stats_eq(&store.stats().unwrap(), &first_stats);
        }
        (first_hashes, first_common, first_stats)
    };

    assert!(db_path.exists());
    {
        let reopened = AtlasStore::open(&db_path).unwrap();
        assert_eq!(reopened.list_codehashes().unwrap(), first_hashes);
        assert_eq!(
            reopened.find_by_selector("0x18160ddd", 100).unwrap(),
            first_common
        );
        assert_stats_eq(&reopened.stats().unwrap(), &first_stats);
    }

    drop(tmp);
    assert!(
        !db_path.exists(),
        "sqlite file should be removed with temp dir"
    );
    assert!(!dir_path.exists(), "temp store directory should be removed");
}

/// A report without a version is one from before there were versions. One of a later version may mean
/// something else.
#[test]
fn an_older_report_is_read_and_a_later_one_refused() {
    let dir = TempStoreDir::new("versions");
    let mut store = AtlasStore::open(&dir.db_path()).unwrap();
    let written = store
        .upsert_bytecode(&[0x00], None, None, "test", None)
        .unwrap();
    let conn = rusqlite::Connection::open(dir.db_path()).unwrap();
    let change = |json: &str| {
        let sql = format!("UPDATE bytecodes SET analysis_json = {json}");
        assert_eq!(conn.execute(&sql, []).unwrap(), 1);
        store.get_by_codehash(&written.codehash)
    };

    let older = change("json_remove(analysis_json, '$.analysis_version', '$.engine')");
    let older = older.unwrap().unwrap().analysis;
    assert_eq!(older.engine, None);
    assert_analysis_eq(&older, &written);

    let later = evm_re::analysis::ANALYSIS_VERSION + 1;
    let later = change(&format!(
        "json_set(analysis_json, '$.analysis_version', {later})"
    ));
    let error = later.unwrap_err().to_string();
    assert!(error.contains("newer"), "{error}");
}

/// A report that nobody can read needs a new analysis more than any other.
#[test]
fn a_report_is_outdated_unless_this_engine_wrote_it() {
    let dir = TempStoreDir::new("outdated");
    let mut store = AtlasStore::open(&dir.db_path()).unwrap();
    let written = store
        .upsert_bytecode(&[0x00], None, None, "test", None)
        .unwrap();
    let fingerprint = written.engine.unwrap().fingerprint;
    let conn = rusqlite::Connection::open(dir.db_path()).unwrap();
    let report: String = conn
        .query_row("SELECT analysis_json FROM bytecodes", [], |r| r.get(0))
        .unwrap();
    let outdated = |change: &str| {
        let sql = format!(
            "WITH was(json) AS (SELECT ?1) UPDATE bytecodes SET analysis_json = (SELECT {change} FROM was)"
        );
        assert_eq!(conn.execute(&sql, [&report]).unwrap(), 1);
        store.outdated_codehashes(&fingerprint).unwrap()
    };
    // The place and the spelling of the other fields do not matter.
    for change in [
        "json",
        "json_pretty(json)",
        "json_set(json, '$.raw_len', 7)",
    ] {
        assert!(outdated(change).is_empty(), "{change}");
    }
    for change in [
        "json_set(json, '$.engine.fingerprint', '0123456789abcdef')",
        "json_set(json, '$.engine.fingerprint', NULL)",
        "json_set(json, '$.engine', NULL)",
        "json_remove(json, '$.engine')",
        "json_array(json)",
        "'null'",
        "''",
        "substr(json, 1, 200)",
        "json || '}'",
        "x'00ff'",
    ] {
        assert_eq!(
            outdated(change),
            std::slice::from_ref(&written.codehash),
            "{change}"
        );
    }
}
