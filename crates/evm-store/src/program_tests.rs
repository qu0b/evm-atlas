use super::*;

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
const CODE: &str = "6080604052348015600f57600080fd5b506004361060325760003560e01c806310055c1d1460375780634fd9efc414604f575b600080fd5b603d6069565b60408051918252519081900360200190f35b603d60048036036020811015606357600080fd5b5035608d565b7fROLE90565b6000336001600160a01b037fOWNER161460c357600080fd5b507fFEE90039056fea2646970667358221220DIGEST64736f6c6343RELEASE0033";

/// Behind the code of 0.6.12, without the last two bytes of the length.
const METADATA_LEN: usize = 53;

/// The code with these bytes in each place, so other ones mean another constant, immutable, or source text.
fn code([role, owner, fee, digest]: [&str; 4], release: &str) -> Vec<u8> {
    let text = [
        ("ROLE", role),
        ("OWNER", owner),
        ("FEE", fee),
        ("DIGEST", digest),
    ];
    let text = text.iter().fold(CODE.to_string(), |text, (name, byte)| {
        text.replace(name, &byte.repeat(32))
    });
    hex::decode(text.replace("RELEASE", release)).unwrap()
}

/// None of these bytes is a letter, so none of the operands is a text.
const FIRST: [&str; 4] = ["91", "92", "93", "44"];
const RELEASE: &str = "00060c";

#[test]
fn contracts_with_other_immutables_or_metadata_are_the_same_program() {
    let first = code(FIRST, RELEASE);
    let program = program_digest(&first);
    assert!(program.is_some());
    // The owner, the fee, both, and another text of the source, such as a comment.
    for other in [
        ["91", "ab", "93", "44"],
        ["91", "92", "ab", "44"],
        ["91", "ab", "cd", "44"],
        ["91", "92", "93", "ab"],
    ] {
        assert_eq!(program_digest(&code(other, RELEASE)), program, "{other:?}");
    }
    // Another release that makes the same code, and a setting that leaves out the metadata.
    assert_eq!(program_digest(&code(FIRST, "00081c")), program);
    let without = &first[..first.len() - METADATA_LEN];
    assert_eq!(program_digest(without), program);
    // The compiler lists its immutables, but the code does not, so a constant of this size looks like one.
    let other = code(["ab", "92", "93", "44"], RELEASE);
    assert_eq!(program_digest(&other), program);
}

#[test]
fn any_other_change_makes_another_program() {
    let first = code(FIRST, RELEASE);
    let program = program_digest(&first);
    let is_free = |at: usize| {
        (0..3).any(|i| {
            let bytes = hex::decode(FIRST[i].repeat(32)).unwrap();
            let start = first.windows(32).position(|window| window == bytes);
            (0..32).contains(&(at.wrapping_sub(start.unwrap())))
        })
    };
    for at in 0..first.len() - METADATA_LEN {
        // One bit, so a `PUSH32` becomes a `PUSH31`, a `SUB` a `MUL`, and a jump goes somewhere else.
        let mut other = first.clone();
        other[at] ^= 1;
        assert_eq!(program_digest(&other) == program, is_free(at), "{at}");
    }
}

#[test]
fn a_compiler_without_immutables_only_writes_constants() {
    let differs = |release: &str| {
        let [one, two] = ["92", "ab"].map(|owner| code(["91", owner, "93", "44"], release));
        program_digest(&one) != program_digest(&two)
    };
    // 0.5.17, 0.6.4, 0.6.5, 0.7.0, 0.8.28, and 0.10.0.
    let releases = ["000511", "000604", "000605", "000700", "00081c", "000a00"];
    assert_eq!(
        releases.map(differs),
        [true, true, false, false, false, false]
    );

    // solc 0.5.8 and older do not name their release, and Vyper has its immutables behind the code.
    let push = |byte: u8| [&[PUSH32][..], &[byte; 32], &[0x5f, 0x55, 0]].concat();
    let swarm = |digest: &str| format!("a165627a7a72305820{}0029", digest.repeat(32));
    for (metadata, is_same) in [
        (swarm("44"), false),
        ("a165767970657283000309000b".into(), false),
        // Whoever left it out, or solx, can have immutables.
        (String::new(), true),
    ] {
        let [one, two] = [1, 2].map(|byte| {
            let code = [push(byte), hex::decode(&metadata).unwrap()].concat();
            program_digest(&code)
        });
        assert_eq!(one == two, is_same, "{metadata}");
    }
    let swarm = |digest| [push(1), hex::decode(swarm(digest)).unwrap()].concat();
    assert_eq!(program_digest(&swarm("44")), program_digest(&swarm("ab")));
}

/// The digest of code that pushes and stores this number, with zeros behind it.
fn push(operand: &[u8]) -> Option<Codehash> {
    let mut code = vec![0; 36];
    (code[0], code[33], code[34]) = (PUSH32, 0x5f, 0x55);
    code[1..=operand.len()].copy_from_slice(operand);
    program_digest(&code)
}

/// Many copies of a trap differ in pieces of a hidden address only, and tokens in their name. Others call another
/// function or revert with another error, whose selectors solc pushes like texts. One source with one of these
/// proves none of the others.
#[test]
fn texts_and_selectors_are_constants() {
    let zero = push(&[]);
    let constants: [&[u8]; 11] = [
        b"0x82b",
        b"0590",
        b"A",
        "USD\u{3a4}".as_bytes(),
        b"two words",
        b"a revert reason with 32 letters.",
        b"</text>\n\t<text class=\"a\">\r\n  .",
        // `implementation()`, `masterCopy()`, and OpenZeppelin's `FailedCall()`.
        &[0x5c, 0x60, 0xda, 0x1b],
        &[0xa6, 0x19, 0x48, 0x6e],
        &[0xd6, 0xbd, 0xa2, 0x75],
        // The largest `bytes28`.
        &[0xff; 28],
    ];
    for (i, constant) in constants.iter().enumerate() {
        assert_ne!(push(constant), zero, "{constant:x?}");
        for other in &constants[..i] {
            assert_ne!(push(constant), push(other), "{constant:x?} {other:x?}");
        }
    }
}

#[test]
fn a_number_that_can_be_an_immutable_does_not_count() {
    let zero = push(&[]);
    let address = [&[0; 12][..], &[0x41; 20]].concat();
    let small = [&[0; 31][..], &[0x41]].concat();
    let round = [&[0; 16][..], &[0x41], &[0; 15]].concat();
    let hash: Vec<u8> = (0..32u8).map(|i| 0x41 ^ i.wrapping_mul(37)).collect();
    // OpenZeppelin has the name of a token in an immutable, with its length in the last byte.
    let mut name = [0; 32];
    name[..5].copy_from_slice(b"Token");
    name[31] = 5;
    // -10^18.
    let mut negative = [0xff; 32];
    negative[24..].copy_from_slice(&(-(10_i64.pow(18))).to_be_bytes());
    for number in [
        &address[..],
        &small,
        &round,
        &[0xff; 32],
        &hash,
        &hash[..29],
        &name,
        &negative,
    ] {
        assert_eq!(push(number), zero, "{number:x?}");
    }
}

/// `library L { function next(uint256 x) external pure returns (uint256) { return x + 1; } }`, by solc 0.8.28
/// with `--optimize`, at two addresses.
#[test]
fn a_library_is_the_same_program_at_each_address() {
    let library = |address: u8| {
        let code = "73000000000000000000000000000000000000000030146080604052600436106032575f3560e01c8063edd004e5146036575b5f5ffd5b604560413660046067565b6057565b60405190815260200160405180910390f35b5f6061826001607d565b92915050565b5f602082840312156076575f5ffd5b5035919050565b80820180821115606157634e487b7160e01b5f52601160045260245ffdfea2646970667358221220a0960373ed9f681f2c4bebfb93b57cb2d801796db6ba123f72fecb8784977c9164736f6c634300081c0033";
        let mut code = hex::decode(code).unwrap();
        assert_eq!(code[..21], [&[PUSH20][..], &[0; 20]].concat());
        code[1..21].fill(address);
        code
    };
    let program = program_digest(&library(1));
    assert_eq!(program_digest(&library(2)), program);
    assert_eq!(program_digest(&library(0)), program);

    // Any other address is a constant of the source: with other instructions behind it, or not at the start.
    for changed in [21, 22] {
        let other = |address: u8| {
            let mut code = library(address);
            code[changed] ^= 1;
            program_digest(&code)
        };
        assert_ne!(other(1), other(2), "{changed}");
    }
    let behind = |address: u8| program_digest(&[&[0x5b][..], &library(address)].concat());
    assert_ne!(behind(1), behind(2));
}

/// A `PUSH2` with the operand `0x7f00`, and code behind it. Read from the wrong byte, that is a `PUSH32`.
#[test]
fn an_operand_is_no_instruction() {
    let code = |number: &str| hex::decode(format!("617f0060{number}{}", "5b".repeat(40))).unwrap();
    assert_ne!(program_digest(&code("01")), program_digest(&code("02")));
    // And the instruction in front of a number that does not count still counts: this is a `STOP`.
    let [push, stop] =
        [PUSH32, 0].map(|opcode| program_digest(&[&[opcode][..], &[0; 32]].concat()));
    assert_ne!(push, stop);
}

#[test]
fn code_that_breaks_off_is_no_error() {
    let library = [&[PUSH20][..], &[1; 20], &IS_CALLED_DIRECTLY].concat();
    for code in [code(FIRST, RELEASE), library] {
        for len in 0..=code.len() {
            assert_eq!(program_digest(&code[..len]).is_none(), len == 0, "{len}");
        }
    }
    assert_ne!(program_digest(&[PUSH32]), program_digest(&[PUSH32, 0]));
    assert_eq!(program_digest(&[PUSH32, 1]), program_digest(&[PUSH32, 0]));
    // What an account with a delegation has instead of code.
    let delegation = [&[0xef, 0x01, 0x00][..], &[1; 20]].concat();
    assert_eq!(program_digest(&delegation), None);
}

/// solc writes an immutable address with 32 bytes as well. One with 20 is a constant, and so is any other number.
#[test]
fn a_shorter_number_is_no_immutable() {
    for len in 1..=32 {
        let code = |byte: u8| {
            let operand = vec![byte; usize::from(len)];
            [&[0x5f + len][..], &operand, &[0x5f, 0x55, 0]].concat()
        };
        let is_same = program_digest(&code(1)) == program_digest(&code(2));
        assert_eq!(is_same, len == 32, "PUSH{len}");
    }
}

/// A catalog can say which compiler made a contract with a source, whatever its metadata says.
#[test]
fn without_immutables_every_number_counts() {
    let digest = |bytes| code_digest(&code(bytes, RELEASE), false);
    let first = digest(FIRST);
    assert!(first.is_some());
    assert_ne!(first, code_digest(&code(FIRST, RELEASE), true));
    for (other, is_same) in [
        (["91", "92", "93", "ab"], true),
        (["91", "ab", "93", "44"], false),
        (["91", "92", "ab", "44"], false),
        (["ab", "92", "93", "44"], false),
    ] {
        assert_eq!(digest(other) == first, is_same, "{other:?}");
    }
    let code = code(FIRST, RELEASE);
    for len in 0..=code.len() {
        assert_eq!(
            code_digest(&code[..len], false).is_none(),
            len == 0,
            "{len}"
        );
    }
    assert_ne!(
        code_digest(&[PUSH32, 1], false),
        code_digest(&[PUSH32, 0], false)
    );
}
