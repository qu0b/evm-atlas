//! What the functions of final ERCs return.
//!
//! The code often does not show the type of a result: a `uint8` that solc has not cleaned, or an `address` that is
//! stored as it is. One such word leaves a function without any `returns`, so nobody can call the skeleton of a token
//! like a token. If the signature is one of an ERC, the ERC says what the type is.
//!
//! That is what the function should return and not what it does return. So it only fills in what the code leaves open,
//! and only if everything else that the code shows agrees.

use super::returns::UNKNOWN;

/// The results of the functions in each ERC. Those that return nothing are not listed. `transferFrom` is also in ERC-721,
/// where it returns nothing, and the code always shows how many words there are.
const RESULTS: &[(&str, &[(&str, &[&str])])] = &[
    (
        "ERC-20",
        &[
            ("name()", &["string"]),
            ("symbol()", &["string"]),
            ("decimals()", &["uint8"]),
            ("totalSupply()", &["uint256"]),
            ("balanceOf(address)", &["uint256"]),
            ("allowance(address,address)", &["uint256"]),
            ("transfer(address,uint256)", &["bool"]),
            ("approve(address,uint256)", &["bool"]),
            ("transferFrom(address,address,uint256)", &["bool"]),
        ],
    ),
    ("ERC-165", &[("supportsInterface(bytes4)", &["bool"])]),
    ("ERC-173", &[("owner()", &["address"])]),
    (
        "ERC-721",
        &[
            ("ownerOf(uint256)", &["address"]),
            ("getApproved(uint256)", &["address"]),
            ("isApprovedForAll(address,address)", &["bool"]),
            ("tokenURI(uint256)", &["string"]),
            ("tokenByIndex(uint256)", &["uint256"]),
            ("tokenOfOwnerByIndex(address,uint256)", &["uint256"]),
            (
                "onERC721Received(address,address,uint256,bytes)",
                &["bytes4"],
            ),
        ],
    ),
    (
        "ERC-1155",
        &[
            ("balanceOf(address,uint256)", &["uint256"]),
            ("balanceOfBatch(address[],uint256[])", &["uint256[]"]),
            ("uri(uint256)", &["string"]),
            (
                "onERC1155Received(address,address,uint256,uint256,bytes)",
                &["bytes4"],
            ),
            (
                "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
                &["bytes4"],
            ),
        ],
    ),
    (
        "ERC-1271",
        &[("isValidSignature(bytes32,bytes)", &["bytes4"])],
    ),
    (
        "ERC-2612",
        &[
            ("nonces(address)", &["uint256"]),
            ("DOMAIN_SEPARATOR()", &["bytes32"]),
        ],
    ),
    (
        "ERC-2981",
        &[("royaltyInfo(uint256,uint256)", &["address", "uint256"])],
    ),
    (
        "ERC-4626",
        &[
            ("asset()", &["address"]),
            ("totalAssets()", &["uint256"]),
            ("convertToShares(uint256)", &["uint256"]),
            ("convertToAssets(uint256)", &["uint256"]),
            ("maxDeposit(address)", &["uint256"]),
            ("maxMint(address)", &["uint256"]),
            ("maxWithdraw(address)", &["uint256"]),
            ("maxRedeem(address)", &["uint256"]),
            ("previewDeposit(uint256)", &["uint256"]),
            ("previewMint(uint256)", &["uint256"]),
            ("previewWithdraw(uint256)", &["uint256"]),
            ("previewRedeem(uint256)", &["uint256"]),
            ("deposit(uint256,address)", &["uint256"]),
            ("mint(uint256,address)", &["uint256"]),
            ("withdraw(uint256,address,address)", &["uint256"]),
            ("redeem(uint256,address,address)", &["uint256"]),
        ],
    ),
    (
        "ERC-5267",
        &[(
            "eip712Domain()",
            &[
                "bytes1",
                "string",
                "string",
                "uint256",
                "address",
                "bytes32",
                "uint256[]",
            ],
        )],
    ),
];

/// Types that the code cannot tell from each other have the same name here.
fn as_shown(name: &str) -> &str {
    match name {
        "bytes32" | "int256" => "uint256",
        "uint160" => "address",
        "bytes" => "string",
        name => name,
    }
}

/// The ERC and what it says that the function with this signature returns, if the code leaves a type open and `shown`
/// agrees with everything else. `shown` is `None` if the code of the function was not understood.
///
/// Vyper has no `uint8` before 0.3.1, so its older tokens return their decimals as a `uint256`, and nothing in the code
/// tells the two apart.
pub(super) fn completed(
    signature: &str,
    shown: Option<&[String]>,
    is_vyper: bool,
) -> Option<(&'static str, &'static [&'static str])> {
    let is_open = shown.is_none_or(|shown| shown.iter().any(|name| name == UNKNOWN));
    if !is_open || (is_vyper && signature == "decimals()") {
        return None;
    }
    let (standard, types) = RESULTS.iter().find_map(|(standard, functions)| {
        let (_, types) = functions.iter().find(|(name, _)| *name == signature)?;
        Some((*standard, *types))
    })?;
    // What is not known is the type of one word. Texts and lists have an offset, a length, and data.
    let is_a_word = |ty: &str| !matches!(ty, "string" | "bytes") && !ty.ends_with(']');
    let agrees = |(shown, ty): (&String, &&str)| {
        shown == UNKNOWN && is_a_word(ty) || as_shown(shown) == as_shown(ty)
    };
    shown
        .is_none_or(|shown| shown.len() == types.len() && shown.iter().zip(types).all(agrees))
        .then_some((standard, types))
}

#[cfg(test)]
mod tests {
    use super::super::types::AbiType;
    use super::super::{SigKind, parse_signature};
    use super::*;

    fn of(signature: &str, shown: &[&str]) -> Option<&'static [&'static str]> {
        let shown: Vec<String> = shown.iter().map(|name| name.to_string()).collect();
        completed(signature, Some(&shown), false).map(|(_, types)| types)
    }

    #[test]
    fn older_tokens_of_vyper_have_no_uint8() {
        let open = [UNKNOWN.to_string()];
        assert_eq!(completed("decimals()", Some(&open), true), None);
        assert_eq!(completed("decimals()", None, true), None);
        let owner = completed("owner()", Some(&open), true);
        assert_eq!(owner, Some(("ERC-173", &["address"][..])));
    }

    #[test]
    fn a_standard_fills_in_what_the_code_leaves_open() {
        assert_eq!(of("decimals()", &["?"]), Some(&["uint8"][..]));
        assert_eq!(
            of("royaltyInfo(uint256,uint256)", &["?", "uint256"]),
            Some(&["address", "uint256"][..])
        );
        let domain = [
            "bytes1",
            "string",
            "string",
            "uint256",
            "?",
            "uint256",
            "uint256[]",
        ];
        let types = of("eip712Domain()", &domain).unwrap();
        assert_eq!(types[4..6], ["address", "bytes32"]);
    }

    #[test]
    fn a_standard_answers_if_the_code_was_not_understood() {
        let name = completed("name()", None, false);
        assert_eq!(name, Some(("ERC-20", &["string"][..])));
        assert_eq!(completed("getName()", None, false), None);
    }

    #[test]
    fn what_the_code_shows_is_never_replaced() {
        // Nothing is open.
        assert_eq!(of("decimals()", &["uint256"]), None);
        assert_eq!(of("transfer(address,uint256)", &[]), None);
        // It returns something else, or another number of words.
        assert_eq!(of("royaltyInfo(uint256,uint256)", &["?", "bool"]), None);
        assert_eq!(of("owner()", &["?", "?"]), None);
        assert_eq!(of("name()", &["?", "?"]), None);
        // One word is no text and no list, as in tokens whose name is a `bytes32`.
        assert_eq!(of("name()", &["?"]), None);
        assert_eq!(of("uri(uint256)", &["?"]), None);
        assert_eq!(of("balanceOfBatch(address[],uint256[])", &["?"]), None);
        // No ERC has these.
        assert_eq!(of("decimals(uint256)", &["?"]), None);
        assert_eq!(of("getOwner()", &["?"]), None);
    }

    #[test]
    fn the_table_is_spelled_like_signatures() {
        let mut seen = std::collections::BTreeSet::new();
        for (signature, types) in RESULTS.iter().flat_map(|(_, functions)| *functions) {
            let parsed = parse_signature(signature, SigKind::Function).expect(signature);
            assert_eq!(&parsed.canonical, signature);
            assert!(seen.insert(signature), "{signature} is there twice");
            for name in *types {
                assert_eq!(&AbiType::from_return(name).canonical(), name, "{signature}");
            }
        }
    }
}
