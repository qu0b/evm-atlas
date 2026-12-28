//! `emit` declares the types that the bytecode shows, wherever the bytecode comes from.

use evm_store::AtlasStore;
use std::process::Command;

/// solc 0.8.28 with `--optimize --no-cbor-metadata`:
///
/// ```solidity
/// contract Small {
///     address private owner;
///     bool private paused;
///     receive() external payable {}
///     function pause(bool on) external { require(msg.sender == owner); paused = on; }
///     function isOwner(address who) external view returns (bool) { return who == owner; }
///     function getOwner() external view returns (address) { return owner; }
///     function label() external pure returns (string memory) { return "atlas"; }
/// }
/// ```
const RUNTIME: &str = "\
    608060405260043610610041575f3560e01c806302329a291461004c5780632f54bf6e1461006d578063893d\
    20e8146100af578063cb4774c4146100d5575f5ffd5b3661004857005b5f5ffd5b348015610057575f5ffd5b\
    5061006b61006636600461013a565b610108565b005b348015610078575f5ffd5b5061009a61008736600461\
    0160565b5f546001600160a01b0391821691161490565b60405190151581526020015b60405180910390f35b\
    3480156100ba575f5ffd5b505f546040516001600160a01b0390911681526020016100a6565b3480156100e0\
    575f5ffd5b50604080518082018252600581526461746c617360d81b602082015290516100a6919061018656\
    5b5f546001600160a01b0316331461011d575f5ffd5b5f8054911515600160a01b0260ff60a01b1990921691\
    9091179055565b5f6020828403121561014a575f5ffd5b81358015158114610159575f5ffd5b939250505056\
    5b5f60208284031215610170575f5ffd5b81356001600160a01b0381168114610159575f5ffd5b602081525f\
    82518060208401528060208501604085015e5f604082850101526040601f19601f8301168401019150509291\
    505056";

fn emit(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["emit", "--no-sigs"])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// The declaration in the only line that has `part`, without the comment behind it.
fn declaration<'a>(skeleton: &'a str, part: &str) -> &'a str {
    let mut lines = skeleton.lines().filter(|line| line.contains(part));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        panic!("not one line with {part:?}:\n{skeleton}");
    };
    line.split(" {")
        .next()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
}

#[test]
fn the_types_of_results_and_storage_are_declared() {
    let skeleton = emit(&["--bytecode", RUNTIME]);
    for (selector, end) in [
        ("0x2f54bf6e", "external view returns (bool)"),
        ("0x893d20e8", "external view returns (address)"),
        ("0xcb4774c4", "external pure returns (string memory)"),
        // It returns nothing, and so nothing is claimed.
        ("0x02329a29", "external"),
    ] {
        let function = declaration(&skeleton, selector);
        assert!(function.ends_with(end), "{function}");
    }
    // Two variables in one slot, and a call without data has a function of its own.
    assert!(declaration(&skeleton, "address internal").contains("slot_0"));
    assert!(declaration(&skeleton, "bool internal").contains("slot_0"));
    assert_eq!(
        declaration(&skeleton, "receive"),
        "receive() external payable"
    );
    assert!(!skeleton.contains("fallback("), "{skeleton}");
}

#[test]
fn the_types_do_not_depend_on_the_source_of_the_bytecode() {
    let db = std::env::temp_dir().join(format!("evm_atlas_emit_types_{}.db", std::process::id()));
    let address = "0x1111111111111111111111111111111111111111";
    let code = hex::decode(RUNTIME).unwrap();
    let stored = AtlasStore::open(&db)
        .unwrap()
        .upsert_bytecode(&code, Some(address), None, "rpc", None)
        .unwrap();
    let path = db.to_str().unwrap();
    let by_address = emit(&["--db", path, "--address", address]);
    let by_codehash = emit(&["--db", path, "--codehash", &stored.codehash]);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{path}{suffix}"));
    }
    let from_argument = emit(&["--bytecode", RUNTIME]);
    assert_eq!(by_address, from_argument);
    assert_eq!(by_codehash, from_argument);
}
