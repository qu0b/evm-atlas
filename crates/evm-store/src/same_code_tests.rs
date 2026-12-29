use super::*;
use rusqlite::params;

/// What solc 0.6.12 makes of this, with `--optimize`:
///
/// ```solidity
/// contract A {
///     address immutable owner;
///     uint256 immutable fee;
///     bytes32 constant ROLE = 0x1111111111111111111111111111111111111111111111111111111111111111;
///     constructor(address o, uint256 f) public { owner = o; fee = f; }
///     function take(uint256 x) external view returns (uint256) { require(msg.sender == owner); return x - fee; }
///     function role() external pure returns (bytes32) { return ROLE; }
/// }
/// ```
const CODE: &str = "6080604052348015600f57600080fd5b506004361060325760003560e01c806310055c1d1460375780634fd9efc414604f575b600080fd5b603d6069565b60408051918252519081900360200190f35b603d60048036036020811015606357600080fd5b5035608d565b7fROLE90565b6000336001600160a01b037fOWNER161460c357600080fd5b507fFEE90039056fea2646970667358221220DIGEST64736f6c634300060c0033";

/// The code with these bytes in each place, so other ones mean another constant, immutable, or source text.
fn code([role, owner, fee, digest]: [&str; 4]) -> Vec<u8> {
    let text = [
        ("ROLE", role),
        ("OWNER", owner),
        ("FEE", fee),
        ("DIGEST", digest),
    ];
    let text = text.iter().fold(CODE.to_string(), |text, (name, byte)| {
        text.replace(name, &byte.repeat(32))
    });
    hex::decode(text).unwrap()
}

/// None of these bytes is a letter, so none of the operands is a text.
const FIRST: [&str; 4] = ["91", "92", "93", "44"];

#[test]
fn only_solc_since_0_6_5_has_immutables_in_the_code() {
    for (compiler, version, expected) in [
        (Some("solc"), Some("0.6.4+commit.1dca32f3"), false),
        (Some("solc"), Some("0.5.17+commit.d19bba13"), false),
        (Some("solc"), Some("0.6.5+commit.f956cc89"), true),
        (Some("solc"), Some("0.8.28"), true),
        (Some("solc"), Some("0.10.0"), true),
        (Some("solc"), None, false),
        (Some("vyper"), Some("0.8.28"), false),
        (None, Some("0.8.28"), false),
    ] {
        assert_eq!(
            has_immutables(compiler, version),
            expected,
            "{compiler:?} {version:?}"
        );
    }
}

/// A catalog with these codes, each with its address, and with the version of solc if it has a source.
fn catalog(codes: &[(Vec<u8>, Option<&str>)]) -> AtlasStore {
    let mut store = AtlasStore::open_in_memory().unwrap();
    for (i, (code, version)) in codes.iter().enumerate() {
        let address = address(i);
        store
            .upsert_bytecode(code, Some(&address), None, "test", None)
            .unwrap();
        if let Some(version) = version {
            let sql = "INSERT INTO verified_ground_truth (codehash, source_provider, contract_name, compiler, \
                       compiler_version, abi_json) VALUES (?1, 'test', ?2, 'solc', ?3, '[]')";
            let row = params![evm_re::keccak256_hex(code), format!("C{i}"), version];
            store.conn.execute(sql, row).unwrap();
        }
    }
    store
}

fn address(i: usize) -> String {
    format!("0x{:040x}", i + 1)
}

/// The names of the contracts with a source, each with the numbers of those that have its code.
fn found(store: &AtlasStore, limit: usize) -> Vec<(String, Vec<String>)> {
    let sources = store.same_code(limit).unwrap().sources;
    let named = sources.into_iter().map(|source| {
        let addresses = source.contracts.into_iter().map(|c| c.address.unwrap());
        let mut addresses: Vec<String> = addresses.collect();
        addresses.sort();
        (source.known.contract_name.unwrap(), addresses)
    });
    named.collect()
}

#[test]
fn a_catalog_lists_the_contracts_that_need_no_new_source() {
    let mut other_code = code(["91", "95", "96", "44"]);
    other_code[4] = 0x34;
    let old = |constant: &str| hex::decode(format!("7f{}5f5500", constant.repeat(32))).unwrap();
    let store = catalog(&[
        (code(FIRST), Some("0.6.12+commit.27d51765")),
        (code(["91", "95", "96", "44"]), None),
        (code(["91", "97", "98", "ab"]), None),
        (other_code, None),
        // A compiler that has no immutables, so another number is another constant.
        (old("01"), Some("0.5.17+commit.d19bba13")),
        (old("02"), None),
        ([old("01"), CBOR.to_vec()].concat(), None),
    ]);
    let expected = vec![
        ("C0".to_string(), vec![address(1), address(2)]),
        ("C4".to_string(), vec![address(6)]),
    ];
    assert_eq!(found(&store, 10), expected);
    assert_eq!(found(&store, 1), expected[..1]);

    let same = store.same_code(1).unwrap();
    let counts = (same.without_source, same.have_one, same.more_sources);
    assert_eq!(counts, (5, 3, 1));
    let [source] = &same.sources[..] else {
        panic!("{same:?}")
    };
    assert_eq!(source.known.address, Some(address(0)));
    // Of the contract itself, which can be from another release than the known one.
    let versions = source
        .contracts
        .iter()
        .map(|c| c.compiler_version.as_deref());
    assert_eq!(versions.collect::<Vec<_>>(), [Some("0.6.12"); 2]);
    let same = store.same_code(2).unwrap();
    let version = same.sources[1].contracts[0].compiler_version.as_deref();
    assert_eq!(version, Some("0.5.17"));
    assert!(source.contracts[0].codehash < source.contracts[1].codehash);
}

/// `{"solc": 0.5.17}`, as solc writes it at the end of the code.
const CBOR: &[u8] = &[0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0, 5, 17, 0, 0x0a];

/// Several contracts with the same code have a source: they are no open work, and one of them is named.
#[test]
fn contracts_with_a_source_are_not_listed() {
    let codes = [
        ["91", "01", "01", "44"],
        ["91", "02", "02", "44"],
        ["91", "03", "03", "44"],
    ]
    .map(code);
    let version = Some("0.8.28+commit.7893614a");
    let [a, b, c] = codes;
    let first = if evm_re::keccak256_hex(&a) < evm_re::keccak256_hex(&b) {
        "C0"
    } else {
        "C1"
    };
    let store = catalog(&[(a, version), (b, version), (c, None)]);
    assert_eq!(found(&store, 10), [(first.to_string(), vec![address(2)])]);
    let empty = AtlasStore::open_in_memory().unwrap();
    assert_eq!(empty.same_code(10).unwrap(), SameCode::default());
}

/// A contract that is the same but for immutables as one source, and the same altogether as another one.
#[test]
fn the_same_numbers_are_the_better_sign() {
    let exact = code(["91", "02", "02", "ab"]);
    for turn in 0..2 {
        let mut codes = vec![
            (code(["91", "01", "01", "44"]), Some("0.8.28")),
            (code(["91", "02", "02", "44"]), Some("0.5.17")),
        ];
        codes.rotate_left(turn);
        codes.push((exact.clone(), None));
        let name = format!("C{}", 1 - turn);
        assert_eq!(found(&catalog(&codes), 10), [(name, vec![address(2)])]);
    }
}

/// solc pushes a short text or a selector like an immutable, but the source of a contract with another one does
/// not prove this one.
#[test]
fn a_contract_with_another_text_or_selector_needs_a_source_of_its_own() {
    let store = |role: &str, other: &str| {
        let version = Some("0.8.28+commit.7893614a");
        let [known, other] = [role, other].map(|role| {
            let text = CODE.replace("ROLE", &format!("{role:0<64}"));
            let text = text
                .replace("OWNER", &"92".repeat(32))
                .replace("FEE", &"93".repeat(32));
            hex::decode(text.replace("DIGEST", &"44".repeat(32))).unwrap()
        });
        catalog(&[(known, version), (other, None)])
    };
    // "0x82b" and "0x0590" as texts, and `implementation()` and `masterCopy()`.
    for (role, other) in [("3078383262", "307830353930"), ("5c60da1b", "a619486e")] {
        assert_eq!(found(&store(role, other), 10), [], "{role} {other}");
    }
    // An address is an immutable, or it would be pushed with 20 bytes.
    let owner = |byte: &str| format!("{}{}", "0".repeat(24), byte.repeat(20));
    let expected = [("C0".to_string(), vec![address(1)])];
    assert_eq!(found(&store(&owner("41"), &owner("42")), 10), expected);
}

/// A library compares its own address with the one that is called, which no source decides.
#[test]
fn a_library_at_another_address_needs_no_new_source() {
    let library = |address: u8| [&[0x73][..], &[address; 20], &[0x30, 0x14, 0x60, 0x80]].concat();
    for version in ["0.5.17+commit.d19bba13", "0.8.28+commit.7893614a"] {
        let store = catalog(&[(library(0xa1), Some(version)), (library(0xa2), None)]);
        let expected = [("C0".to_string(), vec![address(1)])];
        assert_eq!(found(&store, 10), expected, "{version}");
    }
}

#[test]
fn damaged_code_is_an_error() {
    let store = catalog(&[
        (code(FIRST), Some("0.8.28")),
        (code(["91", "02", "02", "44"]), None),
    ]);
    let damage = "UPDATE bytecodes SET bytecode_zstd = (SELECT bytecode_zstd FROM bytecodes b WHERE b.codehash <> bytecodes.codehash)";
    store.conn.execute(damage, []).unwrap();
    let err = store.same_code(10).unwrap_err();
    assert!(err.to_string().contains("is damaged"), "{err:#}");
}
