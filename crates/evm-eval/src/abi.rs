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

/// Longest list of words that a static array is written out as.
const MAX_WORDS: usize = 1024;

/// The words that values of these types are encoded as, each by its type.
///
/// A static struct or array is encoded like its members one after another. Whatever is behind an
/// offset, such as a list or a text, is one word. Some types have the same encoding, checks, and
/// cleanup, so no code tells them apart, and each group has one name: `uint256`, `int256`, and
/// `bytes32`; `address` and `uint160`; `bytes` and `string`; `bytes24` and `function`.
///
/// This is the rule of `encoding` in `py/evm_atlas/skeleton_abi.py`.
pub fn words_of(params: &[AbiParam]) -> Vec<String> {
    params.iter().flat_map(|param| encoded(param).0).collect()
}

/// The words of one parameter, and whether they are behind an offset.
fn encoded(param: &AbiParam) -> (Vec<String>, bool) {
    let start = param.abi_type.find('[').unwrap_or(param.abi_type.len());
    let (base, dimensions) = param.abi_type.split_at(start);
    let (mut words, mut is_dynamic) = if base == "tuple" {
        let is_dynamic = param.components.iter().any(|member| encoded(member).1);
        let members = words_of(&param.components);
        if is_dynamic {
            (vec![format!("({})", members.join(","))], true)
        } else {
            (members, false)
        }
    } else {
        let name = match canonical_elementary_type(base).as_str() {
            "int256" | "bytes32" => "uint256".to_string(),
            "uint160" => "address".to_string(),
            "string" => "bytes".to_string(),
            "function" => "bytes24".to_string(),
            other => other.to_string(),
        };
        let is_dynamic = name == "bytes";
        (vec![name], is_dynamic)
    };
    for length in dimensions.split_inclusive(']') {
        let count = length[1..].trim_end_matches(']').parse::<usize>().ok();
        match count {
            Some(count) if !is_dynamic && words.len().saturating_mul(count) <= MAX_WORDS => {
                words = (0..count).flat_map(|_| words.clone()).collect();
            }
            _ => {
                let element = match words.as_slice() {
                    [word] => word.clone(),
                    members => format!("({})", members.join(",")),
                };
                words = vec![format!("{element}{length}")];
                is_dynamic |= count.is_none();
            }
        }
    }
    (words, is_dynamic)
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
    fn types_with_one_encoding_have_the_same_words() {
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
            ("string[2],uint8[][2]", "bytes[2] uint8[][2]"),
            (
                "uint8[2][],uint8[2][3]",
                "(uint8,uint8)[] uint8 uint8 uint8 uint8 uint8 uint8",
            ),
        ] {
            assert_eq!(words(types), expected, "{types}");
        }
    }

    #[test]
    fn types_with_other_encodings_have_other_words() {
        for (one, other) in [
            ("uint256", "uint128"),
            ("uint32", "bytes4"),
            ("uint24", "int24"),
            ("address", "bytes20"),
            ("bool", "uint8"),
            ("uint256", "uint256,uint256"),
            ("bytes", "uint8[]"),
            ("uint256[2]", "uint256[]"),
            ("(uint256,string)", "uint256,string"),
            ("uint256[][2]", "uint256[],uint256[]"),
            ("bool[2][]", "bool[][2]"),
            ("(uint256)[],bool", "(uint256,bool)[]"),
        ] {
            assert_ne!(words(one), words(other), "{one} and {other}");
        }
    }

    #[test]
    fn unusual_types_have_few_words() {
        assert_eq!(words("uint256[1000000000]"), "uint256[1000000000]");
        assert_eq!(
            words("(address,bool)[1000000000][9]"),
            "(address,bool)[1000000000] ".repeat(9).trim_end()
        );
        assert_eq!(words("uint8[0]"), "");
        for malformed in ["", "[", "]", "a[2", "uint8[x]", "uint8[é]", "uint8]["] {
            words_of(&[param(malformed)]);
        }
        assert!(words_of(&[param("tuple")]).is_empty() && words_of(&[]).is_empty());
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
