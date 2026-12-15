use evm_re::ContractAnalysis;
use evm_re::proxy::ProxyKind;
use evm_store::{AtlasStore, StoreStats};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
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
    let proxy_impl_address = "0xAbCdEf0000000000000000000000000000000042";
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
