use evm_store::sigs::{SigLookup, builtin_event_sig, builtin_function_sig, write_signatures};
use redb::{Database, ReadableTableMetadata, TableDefinition};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FN_TABLE: TableDefinition<&str, &str> = TableDefinition::new("fn_sigs_v1");
const EV_TABLE: TableDefinition<&str, &str> = TableDefinition::new("ev_sigs_v1");

const FUNCTION_SIGNATURES: &[&str] = &[
    "name()",
    "symbol()",
    "decimals()",
    "totalSupply()",
    "balanceOf(address)",
    "transfer(address,uint256)",
    "allowance(address,address)",
    "approve(address,uint256)",
    "transferFrom(address,address,uint256)",
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    "nonces(address)",
    "DOMAIN_SEPARATOR()",
    "supportsInterface(bytes4)",
    "ownerOf(uint256)",
    "safeTransferFrom(address,address,uint256)",
    "safeTransferFrom(address,address,uint256,bytes)",
    "setApprovalForAll(address,bool)",
    "getApproved(uint256)",
    "isApprovedForAll(address,address)",
    "tokenURI(uint256)",
    "balanceOf(address,uint256)",
    "balanceOfBatch(address[],uint256[])",
    "safeTransferFrom(address,address,uint256,uint256,bytes)",
    "uri(uint256)",
    "asset()",
    "totalAssets()",
    "deposit(uint256,address)",
    "withdraw(uint256,address,address)",
    "redeem(uint256,address,address)",
    "owner()",
    "transferOwnership(address)",
    "renounceOwnership()",
    "implementation()",
    "admin()",
    "upgradeTo(address)",
    "upgradeToAndCall(address,bytes)",
];

const EVENT_SIGNATURES: &[&str] = &[
    "Transfer(address,address,uint256)",
    "Approval(address,address,uint256)",
    "ApprovalForAll(address,address,bool)",
    "TransferSingle(address,address,address,uint256,uint256)",
    "TransferBatch(address,address,address,uint256[],uint256[])",
    "Deposit(address,address,uint256,uint256)",
    "Withdraw(address,address,address,uint256,uint256)",
    "OwnershipTransferred(address,address)",
    "Upgraded(address)",
    "AdminChanged(address,address)",
];

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("evm-atlas-sigs-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn selector_for(sig: &str) -> String {
    let hash = evm_re::keccak256_hex(sig.as_bytes());
    hash[..10].to_string()
}

fn topic_for(sig: &str) -> String {
    evm_re::keccak256_hex(sig.as_bytes())
}

fn vec_of(items: &[&str]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

#[test]
fn builtins_are_cryptographically_verified() {
    for sig in FUNCTION_SIGNATURES {
        let hash = evm_re::keccak256_hex(sig.as_bytes());
        let selector = &hash[..10];
        assert_eq!(
            builtin_function_sig(selector),
            Some(*sig),
            "selector mismatch for {sig}"
        );
        let unprefixed = &selector[2..];
        assert_eq!(builtin_function_sig(unprefixed), Some(*sig));
        let upper = format!("0X{}", &hash[2..10].to_ascii_uppercase());
        assert_eq!(builtin_function_sig(&upper), Some(*sig));
        assert_eq!(builtin_function_sig(&format!("  {selector}  ")), Some(*sig));
    }
    for sig in EVENT_SIGNATURES {
        let topic = evm_re::keccak256_hex(sig.as_bytes());
        assert_eq!(
            builtin_event_sig(&topic),
            Some(*sig),
            "topic0 mismatch for {sig}"
        );
        let unprefixed = &topic[2..];
        assert_eq!(builtin_event_sig(unprefixed), Some(*sig));
        let upper = format!("0X{}", topic[2..].to_ascii_uppercase());
        assert_eq!(builtin_event_sig(&upper), Some(*sig));
        assert_eq!(builtin_event_sig(&format!("  {topic}  ")), Some(*sig));
    }
    assert_eq!(builtin_function_sig("0xdeadbeef"), None);
    assert_eq!(builtin_event_sig(&format!("0x{}", "00".repeat(32))), None);
}

#[test]
fn write_lookup_roundtrip_across_key_and_value_formats() {
    let dir = TempDir::new();
    let path = dir.path().join("nested").join("sigs.redb");
    let ev_a = format!("0x{}", "aa".repeat(32));
    let ev_b = "bb".repeat(32);

    let (fn_count, ev_count) = write_signatures(
        &path,
        &[
            (
                "0x11111111",
                &["alpha(uint256)", "beta(uint256)", "alpha(uint256)"],
            ),
            (" 0X22222222 ", &["gamma()"]),
            ("33333333", &["delta(bytes)"]),
        ],
        &[
            (&ev_a, &["EventAlpha(address)", "EventAlpha(address)"]),
            (&ev_b, &["EventBeta(uint256)"]),
        ],
    )
    .unwrap();
    assert_eq!((fn_count, ev_count), (3, 2));
    assert!(path.exists());

    let lookup = SigLookup::open_optional(Some(&path));
    assert!(lookup.is_available());
    assert_eq!(lookup.counts(), (3, 2));

    let fns = lookup.lookup_functions(&[
        "0x11111111".to_string(),
        "0X11111111".to_string(),
        "  11111111  ".to_string(),
        "0x22222222".to_string(),
        "33333333".to_string(),
        "0xdeadbeef".to_string(),
    ]);
    assert_eq!(
        fns.get("0x11111111"),
        Some(&vec_of(&["alpha(uint256)", "beta(uint256)"]))
    );
    assert_eq!(
        fns.get("11111111"),
        Some(&vec_of(&["alpha(uint256)", "beta(uint256)"]))
    );
    assert_eq!(fns.get("0x22222222"), Some(&vec_of(&["gamma()"])));
    assert_eq!(fns.get("33333333"), Some(&vec_of(&["delta(bytes)"])));
    assert!(!fns.contains_key("0xdeadbeef"));

    let events = lookup.lookup_events(&[
        ev_a.clone(),
        ev_a.to_ascii_uppercase(),
        ev_b.clone(),
        "00".repeat(32),
    ]);
    assert_eq!(events.get(&ev_a), Some(&vec_of(&["EventAlpha(address)"])));
    assert_eq!(events.get(&ev_b), Some(&vec_of(&["EventBeta(uint256)"])));
    assert_eq!(events.len(), 2);
}

#[test]
fn write_merges_deduplicates_and_updates_existing_entries() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let ev_c = format!("0x{}", "cc".repeat(32));

    assert_eq!(
        write_signatures(
            &path,
            &[("0x11111111", &["alpha(uint256)", "beta(uint256)"])],
            &[],
        )
        .unwrap(),
        (1, 0)
    );
    assert_eq!(
        write_signatures(
            &path,
            &[
                ("0X11111111", &["beta(uint256)", "gamma(uint256)"]),
                ("44444444", &["epsilon()"]),
            ],
            &[(&ev_c, &["EventGamma()"])],
        )
        .unwrap(),
        (2, 1)
    );

    let lookup = SigLookup::open_optional(Some(&path));
    assert_eq!(lookup.counts(), (2, 1));
    let fns = lookup.lookup_functions(&["0x11111111".to_string(), "44444444".to_string()]);
    assert_eq!(
        fns.get("0x11111111"),
        Some(&vec_of(&[
            "alpha(uint256)",
            "beta(uint256)",
            "gamma(uint256)"
        ]))
    );
    assert_eq!(fns.get("44444444"), Some(&vec_of(&["epsilon()"])));
    let events = lookup.lookup_events(std::slice::from_ref(&ev_c));
    assert_eq!(events.get(&ev_c), Some(&vec_of(&["EventGamma()"])));
    drop(lookup);

    let db = Database::open(&path).unwrap();
    let rtxn = db.begin_read().unwrap();
    let table = rtxn.open_table(FN_TABLE).unwrap();
    let value = table.get("11111111").unwrap().unwrap();
    assert_eq!(
        value.value(),
        r#"["alpha(uint256)","beta(uint256)","gamma(uint256)"]"#
    );
    assert!(table.get("0x11111111").unwrap().is_none());
}

#[test]
fn external_prefixed_and_multi_format_values_are_read_and_normalized_on_update() {
    let dir = TempDir::new();
    let path = dir.path().join("external.redb");
    let ev_prefixed = format!("0x{}", "ab".repeat(32));
    let ev_plain = "cd".repeat(32);

    {
        let db = Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut fns = txn.open_table(FN_TABLE).unwrap();
            fns.insert("0xaaaaaaaa", "foo(uint256); bar(uint256)\nfoo(uint256)")
                .unwrap();
            fns.insert("bbbbbbbb", r#"["one()", "two()", "one()", "  three()  "]"#)
                .unwrap();
            fns.insert("0xcccccccc", "  x() ;\n y(); x()  ").unwrap();
            let mut evs = txn.open_table(EV_TABLE).unwrap();
            evs.insert(
                ev_prefixed.as_str(),
                "EvA(address)\nEvB(uint256)\nEvA(address)",
            )
            .unwrap();
            evs.insert(
                ev_plain.as_str(),
                r#"["EvC(address)", "EvD(uint256)", "EvC(address)"]"#,
            )
            .unwrap();
        }
        txn.commit().unwrap();
    }

    let lookup = SigLookup::open_optional(Some(&path));
    assert!(lookup.is_available());
    assert_eq!(lookup.counts(), (3, 2));
    let fns = lookup.lookup_functions(&[
        "0xaaaaaaaa".to_string(),
        "AAAAAAAA".to_string(),
        "0Xaaaaaaaa".to_string(),
        "0xbbbbbbbb".to_string(),
        "cccccccc".to_string(),
    ]);
    assert_eq!(
        fns.get("0xaaaaaaaa"),
        Some(&vec_of(&["foo(uint256)", "bar(uint256)"]))
    );
    assert_eq!(
        fns.get("aaaaaaaa"),
        Some(&vec_of(&["foo(uint256)", "bar(uint256)"]))
    );
    assert_eq!(
        fns.get("0xbbbbbbbb"),
        Some(&vec_of(&["one()", "two()", "three()"]))
    );
    assert_eq!(fns.get("cccccccc"), Some(&vec_of(&["x()", "y()"])));

    let events = lookup.lookup_events(&[ev_prefixed.clone(), ev_plain.clone()]);
    assert_eq!(
        events.get(&ev_prefixed),
        Some(&vec_of(&["EvA(address)", "EvB(uint256)"]))
    );
    assert_eq!(
        events.get(&ev_plain),
        Some(&vec_of(&["EvC(address)", "EvD(uint256)"]))
    );
    drop(lookup);

    let (fn_count, ev_count) = write_signatures(&path, &[("0XAAAAAAAA", &["baz()"])], &[]).unwrap();
    assert_eq!((fn_count, ev_count), (3, 2));
    let lookup = SigLookup::open_optional(Some(&path));
    let fns = lookup.lookup_functions(&["aaaaaaaa".to_string()]);
    assert_eq!(
        fns.get("aaaaaaaa"),
        Some(&vec_of(&["foo(uint256)", "bar(uint256)", "baz()"]))
    );
}

#[test]
fn missing_corrupt_and_empty_paths_fail_gracefully() {
    let dir = TempDir::new();
    let missing = dir.path().join("missing.redb");
    let lookup = SigLookup::open_optional(Some(&missing));
    assert!(!lookup.is_available());
    assert_eq!(lookup.counts(), (0, 0));
    assert!(
        lookup
            .lookup_functions(&["0xa9059cbb".to_string()])
            .is_empty()
    );
    assert!(
        lookup
            .lookup_events(&[topic_for("Transfer(address,address,uint256)")])
            .is_empty()
    );
    let builtin = lookup.lookup_functions_with_builtins(&["0xa9059cbb".to_string()]);
    assert_eq!(
        builtin.get("0xa9059cbb"),
        Some(&vec_of(&["transfer(address,uint256)"]))
    );

    let garbage = dir.path().join("garbage.redb");
    std::fs::write(&garbage, vec![b'x'; 4096]).unwrap();
    let lookup = SigLookup::open_optional(Some(&garbage));
    assert!(!lookup.is_available());
    assert_eq!(lookup.counts(), (0, 0));
    assert!(
        lookup
            .lookup_functions(&["0xa9059cbb".to_string()])
            .is_empty()
    );
    assert!(
        lookup
            .lookup_events(&[topic_for("Transfer(address,address,uint256)")])
            .is_empty()
    );

    let empty = dir.path().join("empty.redb");
    std::fs::write(&empty, []).unwrap();
    let lookup = SigLookup::open_optional(Some(&empty));
    assert!(!lookup.is_available());
    assert_eq!(lookup.counts(), (0, 0));
}

#[test]
fn with_builtins_merges_redb_hits_and_falls_back_without_duplicates() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let transfer_sel = selector_for("transfer(address,uint256)");
    let balance_sel = selector_for("balanceOf(address)");
    let name_sel = selector_for("name()");
    let transfer_topic = topic_for("Transfer(address,address,uint256)");
    let approval_topic = topic_for("Approval(address,address,uint256)");

    write_signatures(
        &path,
        &[
            (&transfer_sel, &["customTransfer(address,uint256)"]),
            (
                &balance_sel,
                &["balanceOf(address)", "legacyBalance(address)"],
            ),
        ],
        &[(
            &transfer_topic,
            &["CustomTransfer(address,address,uint256)"],
        )],
    )
    .unwrap();

    let lookup = SigLookup::open_optional(Some(&path));
    let fns = lookup.lookup_functions_with_builtins(&[
        transfer_sel.clone(),
        balance_sel.clone(),
        name_sel.clone(),
        "0xdeadbeef".to_string(),
    ]);
    assert_eq!(
        fns.get(&transfer_sel),
        Some(&vec_of(&[
            "customTransfer(address,uint256)",
            "transfer(address,uint256)"
        ]))
    );
    assert_eq!(
        fns.get(&balance_sel),
        Some(&vec_of(&["balanceOf(address)", "legacyBalance(address)"]))
    );
    assert_eq!(fns.get(&name_sel), Some(&vec_of(&["name()"])));
    assert!(!fns.contains_key("0xdeadbeef"));

    let events =
        lookup.lookup_events_with_builtins(&[transfer_topic.clone(), approval_topic.clone()]);
    assert_eq!(
        events.get(&transfer_topic),
        Some(&vec_of(&[
            "CustomTransfer(address,address,uint256)",
            "Transfer(address,address,uint256)"
        ]))
    );
    assert_eq!(
        events.get(&approval_topic),
        Some(&vec_of(&["Approval(address,address,uint256)"]))
    );
}

#[test]
fn builtins_are_unique_and_reject_malformed_keys() {
    let selectors: HashSet<String> = FUNCTION_SIGNATURES
        .iter()
        .map(|sig| selector_for(sig))
        .collect();
    assert_eq!(selectors.len(), FUNCTION_SIGNATURES.len());
    let topics: HashSet<String> = EVENT_SIGNATURES.iter().map(|sig| topic_for(sig)).collect();
    assert_eq!(topics.len(), EVENT_SIGNATURES.len());

    for invalid in [
        "",
        " ",
        "0x",
        "0X",
        "0xa9059c",
        "0xa9059cbb00",
        "zzzzzzzz",
        "0xzzzzzzzz",
        "0xa905 9cbb",
    ] {
        assert_eq!(builtin_function_sig(invalid), None, "selector={invalid:?}");
    }
    for invalid in [
        "",
        " ",
        "0x",
        "0X",
        "0xa9059cbb",
        "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
    ] {
        assert_eq!(builtin_event_sig(invalid), None, "topic0={invalid:?}");
    }
}

#[test]
fn lookup_normalizes_keys_and_ignores_invalid_or_empty_inputs() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let ev = "ab".repeat(32);
    write_signatures(
        &path,
        &[("0x11111111", &["alpha()"]), ("22222222", &["beta()"])],
        &[(&ev, &["EventAb()"])],
    )
    .unwrap();

    let lookup = SigLookup::open_optional(Some(&path));
    let fns = lookup.lookup_functions(&[
        "0x11111111".to_string(),
        "0X11111111".to_string(),
        "  11111111  ".to_string(),
        "22222222".to_string(),
    ]);
    assert_eq!(
        fns.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["0x11111111", "11111111", "22222222"]
    );
    assert_eq!(fns.get("0x11111111"), Some(&vec_of(&["alpha()"])));
    assert_eq!(fns.get("11111111"), Some(&vec_of(&["alpha()"])));
    assert_eq!(fns.get("22222222"), Some(&vec_of(&["beta()"])));

    let invalid_fns = lookup.lookup_functions(&[
        String::new(),
        "   ".to_string(),
        "0x".to_string(),
        "0X".to_string(),
        "xyz".to_string(),
        "0x1234".to_string(),
        "zzzzzzzz".to_string(),
        "123456789".to_string(),
        "0x1234 5678".to_string(),
        "0x0x11111111".to_string(),
    ]);
    assert!(invalid_fns.is_empty());
    assert!(lookup.lookup_functions(&[]).is_empty());

    let builtin_fns = lookup.lookup_functions_with_builtins(&[
        "0xA9059CBB".to_string(),
        "a9059cbb".to_string(),
        " 0Xa9059CBB ".to_string(),
        "0xdeadbeef".to_string(),
        "0x1234".to_string(),
        "zzzzzzzz".to_string(),
        "   ".to_string(),
    ]);
    assert_eq!(
        builtin_fns.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["0xa9059cbb", "a9059cbb"]
    );
    assert_eq!(
        builtin_fns.get("0xa9059cbb"),
        Some(&vec_of(&["transfer(address,uint256)"]))
    );
    assert_eq!(
        builtin_fns.get("a9059cbb"),
        Some(&vec_of(&["transfer(address,uint256)"]))
    );

    let events = lookup.lookup_events(&[
        ev.clone(),
        format!("0X{}", ev.to_ascii_uppercase()),
        format!("  {ev}  "),
    ]);
    let prefixed_ev = format!("0x{ev}");
    assert_eq!(
        events.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![prefixed_ev.as_str(), ev.as_str()]
    );
    for sigs in events.values() {
        assert_eq!(sigs, &vec_of(&["EventAb()"]));
    }

    let invalid_events = lookup.lookup_events(&[
        String::new(),
        "   ".to_string(),
        "0x1234".to_string(),
        "11111111".to_string(),
        "0x".to_string(),
        "0X".to_string(),
        std::iter::repeat_n('g', 64).collect(),
    ]);
    assert!(invalid_events.is_empty());
    assert!(lookup.lookup_events(&[]).is_empty());
}

#[test]
fn lookup_merges_multiple_key_conventions_and_write_migrates_them() {
    let dir = TempDir::new();
    let path = dir.path().join("mixed.redb");
    let ev = "ab".repeat(32);

    {
        let db = Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut fns = txn.open_table(FN_TABLE).unwrap();
            fns.insert("11111111", "plain()").unwrap();
            fns.insert("0x11111111", "prefixed(); plain()").unwrap();
            fns.insert("0X11111111", r#"["upper()", "plain()"]"#)
                .unwrap();
            fns.insert("BBBBBBBB", "legacyUpper()").unwrap();
            let mut evs = txn.open_table(EV_TABLE).unwrap();
            evs.insert(ev.as_str(), "PlainEv()").unwrap();
            evs.insert(format!("0x{ev}").as_str(), "PrefixedEv()")
                .unwrap();
        }
        txn.commit().unwrap();
    }

    let lookup = SigLookup::open_optional(Some(&path));
    assert_eq!(lookup.counts(), (4, 2));
    let fns = lookup.lookup_functions(&[
        "0x11111111".to_string(),
        "11111111".to_string(),
        "bbbbbbbb".to_string(),
    ]);
    let expected = vec_of(&["plain()", "prefixed()", "upper()"]);
    assert_eq!(fns.get("0x11111111"), Some(&expected));
    assert_eq!(fns.get("11111111"), Some(&expected));
    assert_eq!(fns.get("bbbbbbbb"), Some(&vec_of(&["legacyUpper()"])));

    let events = lookup.lookup_events(&[ev.clone(), format!("0x{ev}")]);
    let expected_events = vec_of(&["PlainEv()", "PrefixedEv()"]);
    assert_eq!(events.get(&ev), Some(&expected_events));
    assert_eq!(events.get(&format!("0x{ev}")), Some(&expected_events));
    drop(lookup);

    assert_eq!(
        write_signatures(&path, &[("0X11111111", &["new()"])], &[]).unwrap(),
        (2, 2)
    );
    let lookup = SigLookup::open_optional(Some(&path));
    let fns = lookup.lookup_functions(&["11111111".to_string()]);
    assert_eq!(
        fns.get("11111111"),
        Some(&vec_of(&["plain()", "prefixed()", "upper()", "new()"]))
    );
    drop(lookup);

    let db = Database::open(&path).unwrap();
    let rtxn = db.begin_read().unwrap();
    let table = rtxn.open_table(FN_TABLE).unwrap();
    assert_eq!(
        table.get("11111111").unwrap().unwrap().value(),
        r#"["plain()","prefixed()","upper()","new()"]"#
    );
    assert!(table.get("0x11111111").unwrap().is_none());
    assert!(table.get("0X11111111").unwrap().is_none());
    assert!(table.get("BBBBBBBB").unwrap().is_some());
    assert_eq!(table.len().unwrap(), 2);
}

#[test]
fn malformed_and_empty_signature_values_parse_safely() {
    let dir = TempDir::new();
    let path = dir.path().join("values.redb");
    {
        let db = Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut fns = txn.open_table(FN_TABLE).unwrap();
            fns.insert("11111111", "[broken").unwrap();
            fns.insert("22222222", r#"["", "   ", "foo()", " foo() ", "bar()"]"#)
                .unwrap();
            fns.insert("33333333", "alpha() ;\r\nbeta();alpha()\n\n gamma()")
                .unwrap();
            fns.insert("44444444", r#"["x()", 1, null]"#).unwrap();
            fns.insert("55555555", "   \n\t  ").unwrap();
            fns.insert("66666666", r#"[""]"#).unwrap();
        }
        txn.commit().unwrap();
    }

    let lookup = SigLookup::open_optional(Some(&path));
    let fns = lookup.lookup_functions(&[
        "11111111".to_string(),
        "22222222".to_string(),
        "33333333".to_string(),
        "44444444".to_string(),
        "55555555".to_string(),
        "66666666".to_string(),
    ]);
    assert_eq!(fns.get("11111111"), Some(&vec_of(&["[broken"])));
    assert_eq!(fns.get("22222222"), Some(&vec_of(&["foo()", "bar()"])));
    assert_eq!(
        fns.get("33333333"),
        Some(&vec_of(&["alpha()", "beta()", "gamma()"]))
    );
    assert_eq!(fns.get("44444444"), Some(&vec_of(&[r#"["x()", 1, null]"#])));
    assert!(!fns.contains_key("55555555"));
    assert!(!fns.contains_key("66666666"));
}

#[test]
fn write_signatures_rejects_malformed_keys_without_creating_db() {
    let dir = TempDir::new();
    let path = dir.path().join("invalid.redb");
    assert!(write_signatures(&path, &[("", &["foo()"])], &[]).is_err());
    assert!(write_signatures(&path, &[("   ", &["foo()"])], &[]).is_err());
    assert!(write_signatures(&path, &[("0x", &["foo()"])], &[]).is_err());
    assert!(write_signatures(&path, &[("0xzzzzzzzz", &["foo()"])], &[]).is_err());
    assert!(write_signatures(&path, &[("0x1234567", &["foo()"])], &[]).is_err());
    assert!(write_signatures(&path, &[("0x1234567890", &["foo()"])], &[]).is_err());
    assert!(write_signatures(&path, &[], &[("0x12345678", &["Ev()"])]).is_err());
    let non_hex_topic = format!("0x{}", "gg".repeat(32));
    assert!(write_signatures(&path, &[], &[(&non_hex_topic, &["Ev()"])]).is_err());
    assert!(!path.exists());
}

#[test]
fn write_signatures_empty_slices_never_insert_or_overwrite_entries() {
    let dir = TempDir::new();
    let path = dir.path().join("empty-updates.redb");
    let ev = "ab".repeat(32);
    let new_ev = "cc".repeat(32);

    assert_eq!(
        write_signatures(
            &path,
            &[
                ("0x11111111", &["foo()", " bar() ", "foo()"]),
                ("0x22222222", &["baz()"]),
            ],
            &[(&ev, &["Ev()"])],
        )
        .unwrap(),
        (2, 1)
    );

    let updated = write_signatures(
        &path,
        &[
            ("0x11111111", &[]),
            ("0x22222222", &["   ", "", "\t\n"]),
            ("0x33333333", &["", "  "]),
        ],
        &[(&ev, &[]), (&new_ev, &[])],
    )
    .unwrap();
    assert_eq!(updated, (2, 1));

    let lookup = SigLookup::open_optional(Some(&path));
    let fns = lookup.lookup_functions(&[
        "11111111".to_string(),
        "22222222".to_string(),
        "33333333".to_string(),
    ]);
    assert_eq!(fns.get("11111111"), Some(&vec_of(&["foo()", "bar()"])));
    assert_eq!(fns.get("22222222"), Some(&vec_of(&["baz()"])));
    assert!(!fns.contains_key("33333333"));
    let events = lookup.lookup_events(&[ev.clone(), new_ev.clone()]);
    assert_eq!(events.get(&ev), Some(&vec_of(&["Ev()"])));
    assert!(!events.contains_key(&new_ev));
    drop(lookup);

    let db = Database::open(&path).unwrap();
    let rtxn = db.begin_read().unwrap();
    let fns = rtxn.open_table(FN_TABLE).unwrap();
    assert_eq!(fns.len().unwrap(), 2);
    assert!(fns.get("").unwrap().is_none());
    assert!(fns.get("0x").unwrap().is_none());
    assert!(fns.get("0X").unwrap().is_none());

    let cleanup = dir.path().join("cleanup.redb");
    {
        let db = Database::create(&cleanup).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut fns = txn.open_table(FN_TABLE).unwrap();
            fns.insert("77777777", "").unwrap();
            fns.insert("0x88888888", "   ").unwrap();
        }
        txn.commit().unwrap();
    }
    let cleaned =
        write_signatures(&cleanup, &[("77777777", &[]), ("0x88888888", &[])], &[]).unwrap();
    assert_eq!(cleaned, (0, 0));
    let lookup = SigLookup::open_optional(Some(&cleanup));
    assert_eq!(lookup.counts(), (0, 0));
}

#[test]
fn concurrent_read_only_opens_are_supported() {
    let dir = TempDir::new();
    let path = dir.path().join("shared.redb");
    let ev = format!("0x{}", "aa".repeat(32));
    write_signatures(&path, &[("0x11111111", &["alpha()"])], &[(&ev, &["Ev()"])]).unwrap();

    let first = SigLookup::open_optional(Some(&path));
    let second = SigLookup::open_optional(Some(&path));
    assert!(first.is_available());
    assert!(second.is_available());
    assert_eq!(first.counts(), (1, 1));
    assert_eq!(second.counts(), (1, 1));
    assert_eq!(
        second
            .lookup_functions(&["0x11111111".to_string()])
            .get("0x11111111"),
        Some(&vec_of(&["alpha()"]))
    );

    let mut workers = Vec::new();
    for _ in 0..4 {
        let worker_path = path.clone();
        workers.push(std::thread::spawn(move || {
            let lookup = SigLookup::open_optional(Some(&worker_path));
            (
                lookup.is_available(),
                lookup.counts(),
                lookup
                    .lookup_functions(&["0x11111111".to_string()])
                    .get("0x11111111")
                    .cloned(),
            )
        }));
    }
    for worker in workers {
        let (available, counts, sigs) = worker.join().unwrap();
        assert!(available);
        assert_eq!(counts, (1, 1));
        assert_eq!(sigs, Some(vec_of(&["alpha()"])));
    }
    drop(first);
    let third = SigLookup::open_optional(Some(&path));
    assert!(third.is_available());
    assert_eq!(third.counts(), (1, 1));
}
