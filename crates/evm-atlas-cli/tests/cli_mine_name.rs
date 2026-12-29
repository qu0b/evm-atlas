//! `mine-name`: a name for a function that only the bytecode knows.

use std::process::{Command, Output};

fn mine_name(args: [&str; 2], threads: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .arg("mine-name")
        .args(args)
        .env("RAYON_NUM_THREADS", threads)
        .output()
        .expect("run evm-atlas")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Stands behind 6,479 others, so the first piece that a thread takes does not have it.
#[test]
fn the_wished_name_gets_characters_until_it_has_the_selector() {
    let expected = "setFee_00004zz(uint256,(address,bytes)[])";
    let selector = &evm_re::keccak256_hex(expected.as_bytes())[..10];
    for threads in ["1", "7"] {
        let out = mine_name([selector, "setFee(uint256,(address,bytes)[])"], threads);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(text(&out.stdout), format!("{expected}\n"));
        assert_eq!(text(&out.stderr), "");
    }
}

#[test]
fn a_name_that_has_the_selector_stays_as_it_is() {
    for selector in ["0xa9059cbb", "A9059CBB"] {
        let out = mine_name([selector, "transfer(address,uint256)"], "1");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(text(&out.stdout), "transfer(address,uint256)\n");
    }
}

/// A name for something else than what a compiler hashes would only show up as wrong after minutes of
/// work, when the source has another selector than the contract.
#[test]
fn what_no_compiler_hashes_is_refused_at_once() {
    for (selector, signature, message) in [
        ("0xa9059cb", "f(uint256)", "invalid 4-byte selector"),
        ("0xa9059cbb", "f(uint)", "`uint256` instead of `uint`"),
        ("0xa9059cbb", "f(uint256 fee)", "no names of parameters"),
        ("0xa9059cbb", "f(address, uint256)", "no spaces"),
        ("0xa9059cbb", "f", "is not a signature"),
        ("0xa9059cbb", "", "is not a signature"),
    ] {
        let out = mine_name([selector, signature], "1");
        assert!(!out.status.success(), "{signature:?}");
        assert_eq!(text(&out.stdout), "");
        assert!(text(&out.stderr).contains(message), "{out:?}");
    }
}
