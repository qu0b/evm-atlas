//! Which constant places of the call data a contract reads.
//!
//! ABI decoders are functions that add the offset of an argument to the start of all of them, so most places
//! are only known across blocks.

use evm_re::analyze_bytecode;

const MATRIX: &str = include_str!("fixtures/calldata_offsets/matrix.txt");

fn offsets(code: &[u8]) -> Vec<u64> {
    analyze_bytecode(code).0.symbolic.calldata_offsets
}

fn matrix() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    rows.map(|row| {
        let (build, runtime) = row.rsplit_once(' ').expect("matrix row");
        (build, hex::decode(runtime).expect("fixture hex"))
    })
}

#[test]
fn compiled_functions_read_their_arguments() {
    let mut rows = 0;
    for (build, code) in matrix() {
        let expected = match build.split(' ').next() {
            Some("CalldataOffsetProbe") => &[4, 0x24, 0x44, 0x64][..],
            // `amounts[at]` lies anywhere in the array, which starts at 4.
            Some("CalldataIndexProbe") => &[0x84],
            other => panic!("unknown contract {other:?}"),
        };
        assert_eq!(offsets(&code), expected, "{build}");
        rows += 1;
    }
    assert_eq!(rows, 42);
}

#[test]
fn a_place_is_known_across_blocks() {
    // PUSH1 4, PUSH1 6, JUMP, STOP, JUMPDEST, CALLDATALOAD
    let mut code = vec![0x60, 4, 0x60, 6, 0x56, 0x00, 0x5b, 0x35, 0x00];
    assert_eq!(offsets(&code), [4]);
    // The same behind a call to a helper that adds 0x20.
    code = vec![0x60, 4, 0x60, 9, 0x90, 0x60, 12, 0x56, 0x00];
    code.extend([0x5b, 0x35, 0x00]); // 9: CALLDATALOAD
    code.extend([0x5b, 0x60, 0x20, 0x01, 0x90, 0x56]); // 12: x + 0x20
    assert_eq!(offsets(&code), [0x24]);
}

#[test]
fn the_places_of_all_paths_are_listed() {
    // x = calldatasize() ? 4 : 0x24; calldataload(x)
    let code = hex::decode("366009576024600f565b6004600f565b3500").unwrap();
    assert_eq!(offsets(&code), [4, 0x24]);
}

#[test]
fn only_arguments_are_listed() {
    let read = |at: u16| {
        let [high, low] = at.to_be_bytes();
        offsets(&[0x61, high, low, 0x35, 0x00])
    };
    for (at, is_listed) in [
        (0, false),
        (3, false),
        (4, true),
        (4096, true),
        (4097, false),
    ] {
        assert_eq!(
            read(at),
            Vec::from_iter(is_listed.then_some(u64::from(at))),
            "{at}"
        );
    }
}

#[test]
fn a_place_that_is_not_read_is_not_listed() {
    for (why, code) in [
        ("swapped with an unknown item", "6004903500"),
        // 0x8000000000000000 * 2 + 4
        ("2^64 + 4", "67800000000000000060020260040135 00"),
        // mstore(0, 4); mstore8(0x1f, 0xff); calldataload(mload(0))
        (
            "one byte of it was overwritten",
            "600460005260ff601f536000513500",
        ),
        // The same with a word at a place that is not known.
        ("a write may hit it", "6004600052600160003552600051 3500"),
        ("code that cannot run", "00600435"),
    ] {
        let code = hex::decode(code.replace(' ', "")).expect(why);
        assert_eq!(offsets(&code), [0; 0], "{why}");
    }
}

#[test]
fn truncated_and_altered_contracts_do_not_panic() {
    for (_, code) in matrix().step_by(7) {
        for end in (0..code.len()).step_by(11) {
            offsets(&code[..end]);
        }
        for at in (0..code.len()).step_by(13) {
            let mut altered = code.clone();
            altered[at] ^= 0x35;
            offsets(&altered);
        }
    }
}
