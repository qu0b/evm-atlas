//! Canonical Solidity ABI signature formatting, hashing, and legacy mutability normalization.
//!
//! These helpers intentionally mirror the formulas in `py/evm_atlas/eval_loop.py` so the
//! standalone Rust scorer and the Python ingestion/eval loop agree on selectors, topics, and
//! mutability labels.

use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

/// Compute `0x` + lowercase hex Keccak256 of UTF-8 text.
pub fn keccak256_hex(text: &str) -> String {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(text.as_bytes());
    hasher.finalize(&mut out);
    format!("0x{}", hex::encode(out))
}

/// Compute `0x` + lowercase hex Keccak256 of arbitrary bytes.
pub fn keccak256_bytes_hex(bytes: &[u8]) -> String {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    format!("0x{}", hex::encode(out))
}

/// One ABI input/output parameter. Only the fields needed for canonical signature formatting are
/// modelled; unknown JSON fields (name, internalType, indexed, ...) are ignored on deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AbiParam {
    #[serde(rename = "type", default)]
    pub abi_type: String,
    #[serde(default)]
    pub components: Vec<AbiParam>,
}

/// One ABI JSON item (function, event, constructor, error, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AbiItem {
    #[serde(rename = "type", default)]
    pub item_type: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub inputs: Vec<AbiParam>,
    #[serde(default)]
    pub outputs: Vec<AbiParam>,
    #[serde(rename = "stateMutability", default)]
    pub state_mutability: Option<String>,
    #[serde(default)]
    pub payable: Option<bool>,
    #[serde(default)]
    pub constant: Option<bool>,
    #[serde(default)]
    pub anonymous: Option<bool>,
}

/// Canonicalize an elementary ABI type, expanding legacy aliases (`uint` -> `uint256`,
/// `int` -> `int256`, `fixed` -> `fixed128x18`, `ufixed` -> `ufixed128x18`,
/// `byte` -> `bytes1`) while preserving any array suffix.
fn canonical_elementary_type(abi_type: &str) -> String {
    let suffix_start = abi_type.find('[').unwrap_or(abi_type.len());
    let (base, suffix) = abi_type.split_at(suffix_start);
    let canonical_base = match base {
        "uint" => "uint256",
        "int" => "int256",
        "fixed" => "fixed128x18",
        "ufixed" => "ufixed128x18",
        "byte" => "bytes1",
        other => other,
    };
    format!("{canonical_base}{suffix}")
}

/// The parts of a list that are separated by commas outside of parentheses.
pub(crate) fn members(list: &str) -> impl Iterator<Item = &str> {
    let mut depth = 0_i32;
    list.split(move |c| {
        depth += i32::from(c == '(') - i32::from(c == ')');
        c == ',' && depth == 0
    })
}

impl AbiParam {
    /// Read a type as signatures have it: `(uint8,bytes)[]` is a list of structs.
    pub fn from_name(name: &str) -> Self {
        let parts = name
            .strip_prefix('(')
            .and_then(|rest| rest.rsplit_once(')'));
        let (abi_type, components) = match parts {
            Some((list, suffix)) => (
                format!("tuple{suffix}"),
                members(list).map(Self::from_name).collect(),
            ),
            None => (name.to_string(), Vec::new()),
        };
        Self {
            abi_type,
            components,
        }
    }
}

/// Canonicalize an ABI parameter type, recursively expanding `tuple` and
/// `tuple[]`/`tuple[N]`/multidimensional component arrays into `(inner)` with the original array
/// suffix preserved, and expanding legacy elementary type aliases.
pub fn canonical_abi_type(param: &AbiParam) -> String {
    if let Some(suffix) = param.abi_type.strip_prefix("tuple")
        && (suffix.is_empty() || suffix.starts_with('['))
    {
        let inner = param
            .components
            .iter()
            .map(canonical_abi_type)
            .collect::<Vec<_>>()
            .join(",");
        return format!("({inner}){suffix}");
    }
    canonical_elementary_type(&param.abi_type)
}

/// Most words that a list of types is written out as. Only an artificial ABI has more.
const MAX_WORDS: usize = 1024;

/// Equal words next to each other: one of them, and how many there are.
type Run = (String, usize);

/// The words that values of these types are encoded as, each by its type.
///
/// A static struct or array is encoded like its members one after another. Whatever is behind an
/// offset, such as a list or a text, is one word, in which `uint8*2` stands for `uint8,uint8`. Some
/// types have the same encoding, checks, and cleanup, so no code tells them apart, and each group has
/// one name: `uint256`, `int256`, and `bytes32`; `address` and `uint160`; `bytes` and `string`;
/// `bytes24` and `function`.
///
/// This is the rule of `encoding` in `py/evm_atlas/skeleton_abi.py`. Both have to agree about the
/// types in `crates/evm-eval/tests/encodings.json`.
pub fn words_of(params: &[AbiParam]) -> Vec<String> {
    let runs = merged(params.iter().flat_map(|param| encoded(param).0));
    let count = runs
        .iter()
        .fold(0, |sum: usize, run| sum.saturating_add(run.1));
    if count > MAX_WORDS {
        return runs.iter().map(written).collect();
    }
    runs.into_iter()
        .flat_map(|(word, count)| std::iter::repeat_n(word, count))
        .collect()
}

fn merged(runs: impl IntoIterator<Item = Run>) -> Vec<Run> {
    let mut merged: Vec<Run> = Vec::new();
    for (word, count) in runs.into_iter().filter(|(_, count)| *count > 0) {
        match merged.last_mut() {
            Some((last, total)) if *last == word => *total = total.saturating_add(count),
            _ => merged.push((word, count)),
        }
    }
    merged
}

fn written((word, count): &Run) -> String {
    match count {
        1 => word.clone(),
        _ => format!("{word}*{count}"),
    }
}

/// What is behind an offset: `runs` as a single word.
fn behind_offset(runs: Vec<Run>) -> String {
    let words: Vec<_> = merged(runs).iter().map(written).collect();
    format!("({})", words.join(","))
}

/// The words of one parameter, and whether they are behind an offset.
fn encoded(param: &AbiParam) -> (Vec<Run>, bool) {
    let start = param.abi_type.find('[').unwrap_or(param.abi_type.len());
    let (base, dimensions) = param.abi_type.split_at(start);
    let (mut runs, mut is_dynamic) = if base == "tuple" {
        let members: Vec<_> = param.components.iter().map(encoded).collect();
        let is_dynamic = members.iter().any(|(_, is_dynamic)| *is_dynamic);
        let runs = members.into_iter().flat_map(|(runs, _)| runs);
        (merged(runs), is_dynamic)
    } else {
        let name = match canonical_elementary_type(base).as_str() {
            "int256" | "bytes32" => "uint256".to_string(),
            "uint160" => "address".to_string(),
            "string" => "bytes".to_string(),
            "function" => "bytes24".to_string(),
            other => other.to_string(),
        };
        // What an engine does not know about a struct can be what puts it behind an offset.
        let is_dynamic = name == "bytes" || name == "?";
        (vec![(name, 1)], is_dynamic)
    };
    if base == "tuple" && is_dynamic {
        runs = vec![(behind_offset(runs), 1)];
    }
    for length in dimensions.split_inclusive(']') {
        let length = length.trim_start_matches('[').trim_end_matches(']');
        let Ok(count) = length.parse::<usize>() else {
            let element = match runs.as_slice() {
                [(word, 1)] => word.clone(),
                _ => behind_offset(runs),
            };
            (runs, is_dynamic) = (vec![(format!("{element}[{length}]"), 1)], true);
            continue;
        };
        runs = match runs.as_slice() {
            [] => runs,
            [(word, times)] => vec![(word.clone(), times.saturating_mul(count))],
            _ if runs.len().saturating_mul(count) <= MAX_WORDS => {
                merged((0..count).flat_map(|_| runs.clone()))
            }
            _ => vec![(format!("<{}>", behind_offset(runs)), count)],
        };
        // Elements that are dynamic are behind offsets, and so is their array, like a struct.
        if is_dynamic {
            runs = vec![(behind_offset(runs), 1)];
        }
    }
    (runs, is_dynamic)
}

/// Canonical ABI signature `name(type1,type2,...)` for a function or event item.
pub fn abi_signature(item: &AbiItem) -> String {
    let args = item
        .inputs
        .iter()
        .map(canonical_abi_type)
        .collect::<Vec<_>>()
        .join(",");
    format!("{}({args})", item.name)
}

/// 4-byte function selector (`0x` + 8 lowercase hex chars) for a function ABI item.
pub fn function_selector(item: &AbiItem) -> String {
    let hash = keccak256_hex(&abi_signature(item));
    hash[..10].to_string()
}

/// 32-byte event topic0 (`0x` + 64 lowercase hex chars) for an event ABI item.
pub fn event_topic0(item: &AbiItem) -> String {
    keccak256_hex(&abi_signature(item))
}

/// Normalize ABI mutability, including legacy Solidity `constant`/`payable` booleans.
///
/// Mirrors `normalize_abi_mutability` in `py/evm_atlas/eval_loop.py`:
/// 1. explicit `stateMutability` wins (lowercased);
/// 2. else legacy `payable == true` -> `"payable"`;
/// 3. else legacy `constant == true` -> `"view"`;
/// 4. else `"nonpayable"`.
pub fn normalize_abi_mutability(item: &AbiItem) -> String {
    if let Some(sm) = &item.state_mutability {
        return sm.to_ascii_lowercase();
    }
    if item.payable == Some(true) {
        return "payable".to_string();
    }
    if item.constant == Some(true) {
        return "view".to_string();
    }
    "nonpayable".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn param(ty: &str) -> AbiParam {
        AbiParam {
            abi_type: ty.to_string(),
            components: Vec::new(),
        }
    }

    fn item(name: &str, inputs: Vec<AbiParam>) -> AbiItem {
        AbiItem {
            item_type: "function".to_string(),
            name: name.to_string(),
            inputs,
            ..AbiItem::default()
        }
    }

    /// The words of a list such as `uint8,(bool,string)[2]`, where parentheses stand for a struct.
    fn words(types: &str) -> String {
        fn parse(rest: &mut &str) -> Vec<AbiParam> {
            let mut params = Vec::new();
            loop {
                let mut one = param("");
                if let Some(inner) = rest.strip_prefix('(') {
                    *rest = inner;
                    one.components = parse(rest);
                    *rest = rest.strip_prefix(')').expect("a closed struct");
                    one.abi_type = "tuple".into();
                }
                let end = rest.find([',', ')']).unwrap_or(rest.len());
                one.abi_type += &rest[..end];
                params.push(one);
                *rest = &rest[end..];
                match rest.strip_prefix(',') {
                    Some(next) => *rest = next,
                    None => return params,
                }
            }
        }
        let mut rest = types;
        let params = parse(&mut rest);
        assert_eq!(rest, "", "{types}");
        words_of(&params).join(" ")
    }

    #[test]
    fn words_are_named_by_their_encoding() {
        for (types, expected) in [
            ("int256,bytes32,uint,int", "uint256 uint256 uint256 uint256"),
            ("uint160,address,function", "address address bytes24"),
            ("string,bytes", "bytes bytes"),
            ("byte,uint8", "bytes1 uint8"),
            (
                "int256[2],(bool,(uint8,address)[2])",
                "uint256 uint256 bool uint8 address uint8 address",
            ),
            ("bytes32[],int8[]", "uint256[] int8[]"),
            ("(bytes32,bool)[]", "(uint256,bool)[]"),
            // What is behind an offset is one word, however long it is.
            ("(uint8,string),bool", "(uint8,bytes) bool"),
            ("string[2],uint8[][2]", "(bytes*2) (uint8[]*2)"),
            (
                "uint8[2][],uint8[2][3]",
                "(uint8*2)[] uint8 uint8 uint8 uint8 uint8 uint8",
            ),
        ] {
            assert_eq!(words(types), expected, "{types}");
        }
    }

    /// The Python tests read the same file.
    #[test]
    fn only_types_with_one_encoding_have_the_same_words() {
        let groups: Vec<Vec<Vec<AbiParam>>> =
            serde_json::from_str(include_str!("../tests/encodings.json")).unwrap();
        let mut seen = std::collections::BTreeMap::new();
        for group in &groups {
            let expected = words_of(&group[0]);
            for types in group {
                assert_eq!(words_of(types), expected, "{types:?}");
            }
            let other = seen.insert(expected, &group[0]);
            assert!(other.is_none(), "{other:?} and {:?}", group[0]);
        }
        assert!(seen.len() >= 40, "{}", seen.len());
    }

    #[test]
    fn unusual_types_have_few_words() {
        for (types, expected) in [
            ("uint256[1000000000]", "uint256*1000000000"),
            ("uint8[1024],bool", "uint8*1024 bool"),
            (
                "(address,bool)[1000000000][9]",
                "<(address,bool)>*9000000000",
            ),
            ("uint8[0]", ""),
            ("uint8[0][1000000000]", ""),
            ("(uint8[0],bool)[2]", "bool bool"),
            ("string[0]", "()"),
        ] {
            assert_eq!(words(types), expected, "{types}");
        }
        let many = words(&format!("string{}", "[1000]".repeat(50)));
        assert_eq!(
            many,
            format!("{}bytes{}", "(".repeat(50), "*1000)".repeat(50))
        );

        for malformed in [
            "",
            "[",
            "]",
            "a[2",
            "uint8[x]",
            "uint8[é]",
            "uint8][",
            "uint8[]é]",
            "uint8[2]é]",
        ] {
            words_of(&[param(malformed)]);
        }
        for empty in [
            "tuple",
            "tuple[1000000000]",
            "tuple[1000000000][1000000000]",
        ] {
            assert!(words_of(&[param(empty)]).is_empty(), "{empty}");
        }
        assert!(words_of(&[]).is_empty());
    }

    #[test]
    fn erc20_transfer_selector() {
        // Port of py/tests/test_eval_loop.py::test_erc20_transfer_selector
        let transfer = AbiItem {
            state_mutability: Some("nonpayable".to_string()),
            ..item("transfer", vec![param("address"), param("uint256")])
        };
        let sig = abi_signature(&transfer);
        assert_eq!(sig, "transfer(address,uint256)");
        assert_eq!(&keccak256_hex(&sig)[..10], "0xa9059cbb");
        assert_eq!(normalize_abi_mutability(&transfer), "nonpayable");
    }

    #[test]
    fn tuple_array_abi_signature() {
        // Port of py/tests/test_eval_loop.py::test_tuple_array_abi_signature
        let submit = item(
            "submit",
            vec![AbiParam {
                abi_type: "tuple[]".to_string(),
                components: vec![param("address"), param("uint256")],
            }],
        );
        assert_eq!(abi_signature(&submit), "submit((address,uint256)[])");
    }

    #[test]
    fn nested_tuple_and_fixed_array_abi_signature() {
        let nested = item(
            "submitBatch",
            vec![
                AbiParam {
                    abi_type: "tuple[2][]".to_string(),
                    components: vec![
                        param("address"),
                        AbiParam {
                            abi_type: "tuple".to_string(),
                            components: vec![param("uint256"), param("bytes32")],
                        },
                    ],
                },
                param("bytes"),
            ],
        );
        assert_eq!(
            abi_signature(&nested),
            "submitBatch((address,(uint256,bytes32))[2][],bytes)"
        );
    }

    #[test]
    fn event_topic0_hash() {
        let transfer_event = AbiItem {
            item_type: "event".to_string(),
            name: "Transfer".to_string(),
            inputs: vec![param("address"), param("address"), param("uint256")],
            ..AbiItem::default()
        };
        assert_eq!(
            abi_signature(&transfer_event),
            "Transfer(address,address,uint256)"
        );
        assert_eq!(
            event_topic0(&transfer_event),
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        );
    }

    #[test]
    fn legacy_abi_mutability() {
        // Port of py/tests/test_eval_loop.py::test_legacy_abi_mutability
        let view = AbiItem {
            constant: Some(true),
            payable: Some(false),
            ..AbiItem::default()
        };
        assert_eq!(normalize_abi_mutability(&view), "view");

        let payable = AbiItem {
            constant: Some(false),
            payable: Some(true),
            ..AbiItem::default()
        };
        assert_eq!(normalize_abi_mutability(&payable), "payable");

        let nonpayable = AbiItem {
            constant: Some(false),
            payable: Some(false),
            ..AbiItem::default()
        };
        assert_eq!(normalize_abi_mutability(&nonpayable), "nonpayable");

        let explicit = AbiItem {
            state_mutability: Some("VIEW".to_string()),
            constant: Some(false),
            payable: Some(true),
            ..AbiItem::default()
        };
        assert_eq!(normalize_abi_mutability(&explicit), "view");
    }

    #[test]
    fn legacy_elementary_type_aliases_are_canonicalized() {
        let item = item(
            "mix",
            vec![
                param("uint"),
                param("int"),
                param("fixed"),
                param("ufixed"),
                param("byte"),
                param("uint[2][]"),
                param("ufixed[]"),
                param("uint256"),
                param("int128"),
                param("fixed128x18"),
            ],
        );
        assert_eq!(
            abi_signature(&item),
            "mix(uint256,int256,fixed128x18,ufixed128x18,bytes1,uint256[2][],ufixed128x18[],uint256,int128,fixed128x18)"
        );
    }

    #[test]
    fn tuple_components_canonicalize_aliases_and_nested_arrays() {
        let item = item(
            "orders",
            vec![AbiParam {
                abi_type: "tuple[][]".to_string(),
                components: vec![
                    param("uint"),
                    AbiParam {
                        abi_type: "tuple[3]".to_string(),
                        components: vec![param("ufixed"), param("byte[]")],
                    },
                ],
            }],
        );
        assert_eq!(
            abi_signature(&item),
            "orders((uint256,(ufixed128x18,bytes1[])[3])[][])"
        );
    }

    #[test]
    fn empty_inputs_signature_and_selector() {
        let total_supply = item("totalSupply", vec![]);
        assert_eq!(abi_signature(&total_supply), "totalSupply()");
        assert_eq!(function_selector(&total_supply), "0x18160ddd");

        let empty_event = AbiItem {
            item_type: "event".to_string(),
            name: "Ping".to_string(),
            ..AbiItem::default()
        };
        assert_eq!(abi_signature(&empty_event), "Ping()");
        assert_eq!(event_topic0(&empty_event).len(), 66);
    }

    #[test]
    fn legacy_mutability_payable_precedes_constant_and_null_state_mutability() {
        let both = AbiItem {
            constant: Some(true),
            payable: Some(true),
            ..AbiItem::default()
        };
        assert_eq!(normalize_abi_mutability(&both), "payable");

        let null_state: AbiItem = serde_json::from_str(
            r#"{"type":"function","name":"f","inputs":[],"stateMutability":null,"constant":true}"#,
        )
        .unwrap();
        assert_eq!(normalize_abi_mutability(&null_state), "view");
    }

    #[test]
    fn json_deserialization_ignores_extra_fields() {
        let json = r#"{
            "type": "function",
            "name": "claim",
            "inputs": [{"name": "to", "type": "address", "internalType": "address"}],
            "outputs": [],
            "stateMutability": "payable"
        }"#;
        let parsed: AbiItem = serde_json::from_str(json).unwrap();
        assert_eq!(abi_signature(&parsed), "claim(address)");
        assert_eq!(normalize_abi_mutability(&parsed), "payable");
    }
}
