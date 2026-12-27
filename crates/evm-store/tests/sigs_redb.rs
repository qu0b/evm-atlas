use evm_store::sigs::{
    ImportReport, Placement, SigLookup, SigMap, SigsError, builtin_event_sig, builtin_function_sig,
    import_signatures, put_standard_names_first, remove_false_names, write_signatures,
};
use redb::{Database, ReadableTableMetadata, TableDefinition};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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

    // A key that is too short for either table does not cost the others their names.
    let mixed = |valid: &str| vec_of(&["", "0x1", "g", valid]);
    let found = lookup.try_lookup_functions(&mixed("11111111")).unwrap();
    assert_eq!(found["11111111"], ["alpha()"]);
    let found = lookup.try_lookup_events(&mixed(&ev)).unwrap();
    assert_eq!(found[&ev], ["EventAb()"]);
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

/// One signature per selector, enough of them for several B-tree levels and leaf pages.
fn write_many(path: &Path, count: u32) -> Vec<String> {
    let entries: Vec<(String, String)> = (0..count)
        .map(|i| (format!("{i:08x}"), format!("generated{i}(uint256,address)")))
        .collect();
    let values: Vec<[&str; 1]> = entries.iter().map(|(_, sig)| [sig.as_str()]).collect();
    let rows: Vec<(&str, &[&str])> = entries
        .iter()
        .zip(&values)
        .map(|((key, _), value)| (key.as_str(), value.as_slice()))
        .collect();
    write_signatures(path, &rows, &[]).unwrap();
    entries.into_iter().map(|(key, _)| key).collect()
}

/// A file lock belongs to the open file, not to the process, so a second handle in this process is
/// locked out exactly like another process would be.
#[test]
fn readers_share_the_file_and_exclude_writers() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    write_signatures(&path, &[("0x11111111", &["alpha()"])], &[]).unwrap();

    let first = SigLookup::open_with_wait(&path, Duration::ZERO).unwrap();
    let second = SigLookup::open_with_wait(&path, Duration::ZERO).unwrap();
    assert_eq!(first.counts(), (1, 0));
    assert_eq!(second.counts(), (1, 0));

    assert!(write_signatures(&path, &[("0x22222222", &["beta()"])], &[]).is_err());
    drop(first);
    assert!(write_signatures(&path, &[("0x22222222", &["beta()"])], &[]).is_err());
    drop(second);
    let counts = write_signatures(&path, &[("0x22222222", &["beta()"])], &[]).unwrap();
    assert_eq!(counts, (2, 0));
}

#[test]
fn a_writer_is_waited_for_and_then_reported() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    write_signatures(&path, &[("0x11111111", &["alpha()"])], &[]).unwrap();

    let writer = Database::open(&path).unwrap();
    let wait = Duration::from_millis(60);
    match SigLookup::open_with_wait(&path, wait) {
        Err(err @ SigsError::Locked { .. }) => {
            assert!(err.to_string().contains("locked by a writer"), "{err}");
            assert!(err.to_string().contains("sigs.redb"), "{err}");
        }
        Err(err) => panic!("expected a lock error, got: {err}"),
        Ok(_) => panic!("opened a database that is being written"),
    }

    let (waiting, started) = std::sync::mpsc::channel();
    let reader_path = path.clone();
    let reader = std::thread::spawn(move || {
        waiting.send(()).unwrap();
        SigLookup::open_with_wait(&reader_path, Duration::from_secs(60)).map(|sigs| sigs.counts())
    });
    started.recv().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    drop(writer);
    assert_eq!(reader.join().unwrap().unwrap(), (1, 0));
}

#[test]
fn reading_never_modifies_the_file() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let keys = write_many(&path, 5_000);
    let before = std::fs::read(&path).unwrap();
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();

    // Also covers a database the user may not write to.
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions).unwrap();

    let sigs = SigLookup::open(&path).unwrap();
    assert_eq!(sigs.try_lookup_functions(&keys).unwrap().len(), keys.len());
    drop(sigs);

    assert!(std::fs::read(&path).unwrap() == before, "file changed");
    let after = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(after, modified);
}

/// A copy taken while a writer has the file open is what a crash leaves behind: `redb` has to repair
/// it on open, which must work without writing to the file.
#[test]
fn an_uncleanly_closed_database_is_readable() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let crashed = dir.path().join("crashed.redb");
    let keys = write_many(&path, 5_000);
    let writer = Database::open(&path).unwrap();
    std::fs::copy(&path, &crashed).unwrap();
    drop(writer);
    let before = std::fs::read(&crashed).unwrap();
    assert!(
        std::fs::read(&path).unwrap() != before,
        "the copy must differ from a cleanly closed database"
    );

    for _ in 0..2 {
        let sigs = SigLookup::open(&crashed).unwrap();
        assert_eq!(sigs.try_lookup_functions(&keys).unwrap().len(), keys.len());
        drop(sigs);
        assert!(std::fs::read(&crashed).unwrap() == before, "file changed");
    }
}

#[test]
fn unusable_files_are_errors_and_never_panic() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let keys = write_many(&path, 5_000);
    let valid = std::fs::read(&path).unwrap();

    let broken = dir.path().join("broken.redb");
    let reason = |content: &[u8]| {
        std::fs::write(&broken, content).unwrap();
        match SigLookup::open(&broken) {
            Err(err @ SigsError::Unreadable { .. }) => err.to_string(),
            Err(err) => panic!("unexpected error kind: {err}"),
            Ok(_) => panic!("opened an unusable file of {} bytes", content.len()),
        }
    };
    assert!(reason(&[]).contains("file is empty"));
    reason(b"redb");
    reason(&[b'x'; 4096]);
    for len in [9, 64, 320, 4096, valid.len() / 2] {
        reason(&valid[..len]);
    }

    let missing = SigLookup::open(&dir.path().join("missing.redb"));
    assert!(matches!(missing, Err(SigsError::Unreadable { .. })));
    match SigLookup::open(dir.path()) {
        Err(err) => assert!(err.to_string().contains("not a regular file"), "{err}"),
        Ok(_) => panic!("opened a directory"),
    }

    // `redb` does not verify checksums on read, so a damaged page can go unnoticed. It must not
    // panic, whether the damage shows on open or during the lookup. A leaf page holds more than 32
    // entries, so every 32nd key still visits all of them.
    let sample: Vec<String> = keys.iter().step_by(32).cloned().collect();
    for start in (0..valid.len()).step_by(valid.len() / 24) {
        let mut damaged = valid.clone();
        let end = (start + 8192).min(damaged.len());
        damaged[start..end].fill(0xff);
        std::fs::write(&broken, &damaged).unwrap();
        if let Ok(sigs) = SigLookup::open(&broken) {
            let _ = sigs.try_lookup_functions(&sample);
        }
    }
}

#[test]
fn events_are_found_among_function_signatures_only_by_full_hash() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let paid = "Paid(address,uint256)";
    let named = "Named(bytes32)";
    let (paid_topic, named_topic) = (topic_for(paid), topic_for(named));
    write_signatures(
        &path,
        &[
            // The first candidate shares only the 4-byte key and must not be used.
            (&selector_for(paid), &["collision(uint256)", paid]),
            (&selector_for(named), &[named]),
            ("0xaaaaaaaa", &["unrelated()"]),
        ],
        &[(&named_topic, &[named])],
    )
    .unwrap();

    let sigs = SigLookup::open(&path).unwrap();
    // Same first 4 bytes as a stored signature, but another event.
    let same_prefix = format!("{}{}", &paid_topic[..10], "00".repeat(28));
    let colliding_only = format!("0xaaaaaaaa{}", "11".repeat(28));
    let upper = format!("0X{}", paid_topic[2..].to_ascii_uppercase());
    let topics = [
        paid_topic.clone(),
        named_topic.clone(),
        same_prefix,
        colliding_only,
        upper,
        paid_topic[2..].to_string(),
        paid_topic[..10].to_string(),
    ];
    let found = sigs.try_lookup_events(&topics).unwrap();
    assert_eq!(found.get(&paid_topic), Some(&vec_of(&[paid])));
    assert_eq!(found.get(&paid_topic[2..]), Some(&vec_of(&[paid])));
    // Present in both tables, reported once.
    assert_eq!(found.get(&named_topic), Some(&vec_of(&[named])));
    assert_eq!(found.len(), 3, "{found:?}");

    // Functions keep every candidate: 4 bytes are all there is to compare.
    let functions = sigs.try_lookup_functions(&[selector_for(paid)]).unwrap();
    assert_eq!(
        functions.get(&selector_for(paid)),
        Some(&vec_of(&["collision(uint256)", paid]))
    );
}

#[test]
fn databases_with_missing_tables_are_not_an_error() {
    let dir = TempDir::new();
    let path = dir.path().join("functions-only.redb");
    let event = "Paid(address,uint256)";
    {
        let db = Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(FN_TABLE).unwrap();
            table.insert(&selector_for(event)[2..], event).unwrap();
        }
        txn.commit().unwrap();
    }
    let sigs = SigLookup::open(&path).unwrap();
    assert_eq!(sigs.counts(), (1, 0));
    let topic = topic_for(event);
    let found = sigs
        .try_lookup_events(std::slice::from_ref(&topic))
        .unwrap();
    assert_eq!(found.get(&topic), Some(&vec_of(&[event])));

    let empty = dir.path().join("no-tables.redb");
    drop(Database::create(&empty).unwrap());
    let sigs = SigLookup::open(&empty).unwrap();
    assert_eq!(sigs.counts(), (0, 0));
    assert!(sigs.try_lookup_events(&[topic]).unwrap().is_empty());
}

fn import(path: &Path, input: &str, placement: Placement) -> ImportReport {
    import_signatures(path, input.as_bytes(), placement, Duration::ZERO).unwrap()
}

#[test]
fn import_computes_every_key_and_finds_functions_and_events() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let input = [FUNCTION_SIGNATURES, EVENT_SIGNATURES]
        .concat()
        .join("\r\n");
    let report = import(&path, &input, Placement::AfterExisting);
    let total = FUNCTION_SIGNATURES.len() + EVENT_SIGNATURES.len();
    assert_eq!((report.lines, report.rejected), (total as u64, 0));
    assert_eq!((report.added, report.selectors), (total as u64, total));

    let sigs = SigLookup::open(&path).unwrap();
    for sig in FUNCTION_SIGNATURES {
        let found = sigs.lookup_functions(&[selector_for(sig)]);
        assert_eq!(found[&selector_for(sig)], [*sig]);
    }
    for sig in EVENT_SIGNATURES {
        let found = sigs.lookup_events(&[topic_for(sig)]);
        assert_eq!(found[&topic_for(sig)], [*sig]);
    }
}

/// These two signatures share the selector 0x42966c68.
const COLLISION: [&str; 2] = ["burn(uint256)", "collate_propagate_storage(bytes16)"];

#[test]
fn import_keeps_input_order_and_places_it_around_existing_candidates() {
    let [burn, junk] = COLLISION;
    let key = selector_for(burn);
    assert_eq!(key, selector_for(junk));
    let old = "existing()";
    for (placement, input, expected) in [
        (Placement::AfterExisting, [burn, junk], [old, burn, junk]),
        (Placement::AfterExisting, [junk, burn], [old, junk, burn]),
        (Placement::BeforeExisting, [burn, junk], [burn, junk, old]),
        (Placement::BeforeExisting, [junk, burn], [junk, burn, old]),
    ] {
        let dir = TempDir::new();
        let path = dir.path().join("sigs.redb");
        // Stored under another spelling of the key, as external databases do.
        let db = Database::create(&path).unwrap();
        let transaction = db.begin_write().unwrap();
        {
            let mut table = transaction.open_table(FN_TABLE).unwrap();
            table.insert(key.as_str(), old).unwrap();
        }
        transaction.commit().unwrap();
        drop(db);

        // Lines for other selectors in between must not matter.
        let input = format!("{}\nname()\n{}\nsymbol()\n{}", input[0], input[1], input[0]);
        let report = import(&path, &input, placement);
        assert_eq!((report.lines, report.added, report.selectors), (5, 4, 3));
        let found = SigLookup::open(&path)
            .unwrap()
            .lookup_functions(std::slice::from_ref(&key));
        assert_eq!(found[&key], expected);

        // Importing the same again changes nothing.
        let again = import(&path, &input, placement);
        assert_eq!((again.added, again.selectors), (0, 3));
        let sigs = SigLookup::open(&path).unwrap();
        assert_eq!(
            sigs.lookup_functions(std::slice::from_ref(&key))[&key],
            expected
        );
    }
}

/// The candidates of one selector stay in order when they are far apart, also in front of old ones.
#[test]
fn preferred_names_keep_their_order_across_other_selectors() {
    for [first, second] in [COLLISION, [COLLISION[1], COLLISION[0]]] {
        let dir = TempDir::new();
        let path = dir.path().join("sigs.redb");
        let input = format!("{first}\nname()\nsymbol()\n{second}");
        import(&path, &input, Placement::BeforeExisting);
        let key = selector_for(first);
        let sigs = SigLookup::open(&path).unwrap();
        let found = sigs.lookup_functions(std::slice::from_ref(&key));
        assert_eq!(found[&key], [first, second]);
    }
}

#[test]
fn import_reports_the_first_rejected_lines_and_not_the_blank_ones() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let bad: Vec<String> = (0..7).map(|n| format!("bad {n}")).collect();
    let input = format!("\n  \nalpha()\r\n\r\n{}\n\n", bad.join("\n\t\n"));
    let report = import(&path, &input, Placement::AfterExisting);
    assert_eq!((report.lines, report.rejected, report.added), (8, 7, 1));
    assert_eq!(report.rejected_examples, bad[..5]);
}

#[test]
fn import_does_not_wait_for_readers() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    import(&path, "alpha()", Placement::AfterExisting);
    let reader = SigLookup::open(&path).unwrap();
    let report = import(&path, "beta()", Placement::AfterExisting);
    assert_eq!((report.added, report.selectors), (1, 2));
    assert_eq!(reader.counts(), (1, 0));
    assert_eq!(SigLookup::open(&path).unwrap().counts(), (2, 0));
}

/// Imports that overlap must wait for each other, or the last one would drop the names of the rest.
#[test]
fn parallel_imports_all_arrive() {
    let dir = TempDir::new();
    let path = dir.path().join("sigs.redb");
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for i in 0..8 {
            let (path, start) = (&path, &start);
            scope.spawn(move || {
                let input = format!("first{i}()\nsecond{i}(uint256)");
                start.wait();
                let wait = Duration::from_secs(60);
                import_signatures(path, input.as_bytes(), Placement::AfterExisting, wait).unwrap()
            });
        }
    });
    assert_eq!(SigLookup::open(&path).unwrap().counts(), (16, 0));
}

/// Another file named by mistake must be refused as it is.
#[test]
fn import_into_a_file_that_is_not_a_database_leaves_it_alone() {
    let dir = TempDir::new();
    let path = dir.path().join("notes.txt");
    let content = "not a database\n".repeat(1000);
    std::fs::write(&path, &content).unwrap();
    let result = import_signatures(
        &path,
        &b"alpha()"[..],
        Placement::AfterExisting,
        Duration::ZERO,
    );
    assert!(result.is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
}

#[test]
fn only_texts_that_hash_to_their_key_are_kept() {
    let transfer = "transfer(address,uint256)";
    let paid = "Paid(address,uint256)";
    let selector = selector_for(transfer);
    let topic = topic_for(paid);
    // Shares the first 4 bytes with the topic, but not the rest.
    let other_topic = format!("{}{}", &topic[..10], "00".repeat(28));
    let unprefixed = topic_for("name()")[2..10].to_string();
    let upper = format!("0X{}", selector[2..].to_ascii_uppercase());
    // Everything after the first one would be declared as `transfer(address,uint256)` or as
    // another function if it was taken for a signature.
    let texts = [
        transfer,
        "claimReward()",
        "transfer(address, uint256)",
        "transfer(address to,uint256 amount)",
        "transfer(address,uint)",
        " transfer(address,uint256)",
        "function transfer(address,uint256)",
        "",
    ];
    let mut names: SigMap = [
        (selector.clone(), vec_of(&texts)),
        (upper.clone(), vec_of(&[transfer])),
        (unprefixed.clone(), vec_of(&["symbol()", "name()"])),
        (topic.clone(), vec_of(&[paid])),
        (other_topic.clone(), vec_of(&[paid])),
    ]
    .into();

    let removed = remove_false_names(&mut names);

    let kept: SigMap = [
        (selector.clone(), vec_of(&[transfer])),
        (upper, vec_of(&[transfer])),
        (unprefixed.clone(), vec_of(&["name()"])),
        (topic, vec_of(&[paid])),
    ]
    .into();
    assert_eq!(names, kept);
    let mut expected: Vec<_> = texts[1..]
        .iter()
        .map(|text| (selector.clone(), text.to_string()))
        .collect();
    expected.push((unprefixed, "symbol()".to_string()));
    expected.push((other_topic, paid.to_string()));
    expected.sort();
    let mut sorted = removed;
    sorted.sort();
    assert_eq!(sorted, expected);
    assert!(remove_false_names(&mut names).is_empty());
}

/// Whoever writes a contract chooses its selectors, so any text has one that it hashes to. The
/// emitter reads a signature out of these texts, and that one belongs to another selector.
#[test]
fn a_text_that_hashes_to_its_key_must_still_be_a_signature() {
    for text in [
        "transfer(address to,uint256 amount)",
        "transfer(address, uint256)",
        "transfer(address,uint)",
        "transfer(address calldata,uint256)",
        "function transfer(address,uint256)",
        "transfer(address,uint256) ",
        "transfer(tuple(address,uint256))",
        "transfer",
        "\u{1b}[2J()",
        "",
    ] {
        for key in [selector_for(text), topic_for(text)] {
            let mut names: SigMap = [(key.clone(), vec_of(&[text]))].into();
            let removed = remove_false_names(&mut names);
            assert_eq!(removed, [(key, text.to_string())]);
            assert!(names.is_empty(), "{text:?}");
        }
    }
    for text in ["a()", "$b_1((address,uint256[2])[],bytes)"] {
        for key in [selector_for(text), topic_for(text)] {
            let mut names: SigMap = [(key, vec_of(&[text]))].into();
            let before = names.clone();
            assert!(remove_false_names(&mut names).is_empty());
            assert_eq!(names, before);
        }
    }
}

/// Two texts with the same selector are both true: 4 bytes cannot tell them apart.
#[test]
fn colliding_names_are_both_kept_in_order() {
    let texts = vec_of(&["collate_propagate_storage(bytes16)", "burn(uint256)"]);
    let mut names: SigMap = [("0x42966c68".to_string(), texts)].into();
    let before = names.clone();
    assert!(remove_false_names(&mut names).is_empty());
    assert_eq!(names, before);
}

#[test]
fn standard_names_come_first_and_the_others_stay() {
    let transfer = "0xa9059cbb".to_string();
    let owner = " 0X8DA5CB5B ".to_string();
    let unknown = "0x12345678".to_string();
    let mut names = SigMap::from([
        (
            transfer.clone(),
            vec_of(&[
                "many_msg_babbage(bytes1)",
                "transfer(address,uint256)",
                "third()",
            ]),
        ),
        (unknown.clone(), vec_of(&["b()", "a()"])),
    ]);
    let keys = [transfer.clone(), owner, unknown.clone()];
    let expected = SigMap::from([
        (
            transfer,
            vec_of(&[
                "transfer(address,uint256)",
                "many_msg_babbage(bytes1)",
                "third()",
            ]),
        ),
        ("0x8da5cb5b".to_string(), vec_of(&["owner()"])),
        (unknown, vec_of(&["b()", "a()"])),
    ]);
    // Doing it twice changes nothing more, also when a key is asked for twice.
    for _ in 0..2 {
        put_standard_names_first(&mut names, &keys, builtin_function_sig);
        assert_eq!(names, expected);
    }

    let mut empty = SigMap::new();
    put_standard_names_first(&mut empty, &["0x".into(), "".into()], builtin_event_sig);
    assert!(empty.is_empty());
}
