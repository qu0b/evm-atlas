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
