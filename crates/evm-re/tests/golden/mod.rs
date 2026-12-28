//! The contracts in `corpus/golden`.

use std::path::Path;

/// The path and the bytecode of each contract, in a fixed order.
pub fn contracts() -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/golden/contracts");
    let mut found: Vec<_> = (std::fs::read_dir(dir).expect("the golden corpus"))
        .map(|entry| {
            let path = entry.expect("a file").path();
            let text = std::fs::read_to_string(&path).expect("text");
            let contract: serde_json::Value = serde_json::from_str(&text).expect("JSON");
            let code = contract["bytecode"].as_str().expect("bytecode");
            let code = hex::decode(code.trim_start_matches("0x")).expect("hex");
            (path.display().to_string(), code)
        })
        .collect();
    found.sort();
    assert!(found.len() >= 20, "{} contracts", found.len());
    found
}
