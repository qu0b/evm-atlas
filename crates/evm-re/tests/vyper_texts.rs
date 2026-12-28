//! Texts that Vyper stores as their length and, in the slots behind it, their content.
//!
//! `fixtures/vyper_texts/matrix.txt` holds runtimes compiled from `texts.vy` next to it.

use evm_re::{analyze_bytecode, emit::emit_solidity_skeleton_with_code, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/vyper_texts/matrix.txt");

/// Functions that return a text as it is stored: the number of the variable, whether it is an element of
/// a mapping, the parameter that is the key, and the length that fits in the words of the declared type.
const TEXTS: [(&str, usize, Option<&str>, usize); 6] = [
    ("name()", 0, None, 64),
    ("title()", 0, None, 64),
    ("symbol()", 1, None, 32),
    ("note()", 2, None, 64),
    ("uris(uint256)", 3, Some("arg0"), 128),
    ("uri_of(address,uint256)", 3, Some("arg1"), 128),
];

/// Functions that return only a part of a text, more than one, or one of two.
const OTHERS: [&str; 3] = ["start()", "joined()", "chosen()"];

fn rows() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    (MATRIX.lines().filter(|line| !line.starts_with('#'))).map(|line| {
        let (compiler, runtime) = line.split_once('|').expect("compiler|runtime");
        (compiler, hex::decode(runtime).expect("hex runtime"))
    })
}

fn skeleton(code: &[u8], more: &[(&str, &str)]) -> String {
    let texts = TEXTS.iter().map(|text| text.0).chain(OTHERS);
    let names = (texts.map(|name| (name, name)).chain(more.iter().copied())).map(|(is, called)| {
        let selector = keccak256_hex(is.as_bytes())[..10].to_string();
        (selector, vec![called.to_string()])
    });
    let analysis = analyze_bytecode(code).0;
    emit_solidity_skeleton_with_code(code, &analysis, &names.collect(), &BTreeMap::new())
}

fn body(skeleton: &str, signature: &str) -> String {
    let start = format!("    function {}(", signature.split('(').next().unwrap());
    let line = skeleton.lines().find(|line| line.starts_with(&start));
    let (_, body) = line.expect(signature).split_once(" */").unwrap();
    body.strip_suffix('}').unwrap().trim().to_string()
}

/// The slots of the four variables in this release.
fn slots(compiler: &str) -> [&'static str; 4] {
    match compiler {
        // Each variable has a slot, whose hash is where the text is.
        "vyper 0.2.4" | "vyper 0.2.8" | "vyper 0.2.12" => ["0", "1", "2", "3"],
        // One word too many is reserved for each text.
        "vyper 0.2.16" => ["0", "4", "7", "11"],
        _ => ["0", "3", "5", "8"],
    }
}

#[test]
fn texts_are_read_from_where_vyper_stores_them() {
    let mut count = 0;
    for (compiler, code) in rows() {
        let skeleton = skeleton(&code, &[]);
        let is_hashed = ["0.2.4", "0.2.8", "0.2.12"].map(|version| format!("vyper {version}"));
        let is_hashed = is_hashed.iter().any(|version| version == compiler);
        // From 0.3.3 on, a loop over the words of the text checks how many there are.
        let is_cut = ["vyper 0.2.16", "vyper 0.3.1"].contains(&compiler) || is_hashed;
        for (signature, number, key, most) in TEXTS {
            let hash = |words: &str| format!("uint256(keccak256(abi.encode({words})))");
            let mut slot = slots(compiler)[number].to_string();
            if let Some(key) = key {
                slot = hash(&format!("{slot}, {key}"));
            }
            if is_hashed {
                slot = hash(&slot);
            }
            // One word is copied without a loop, and without a check.
            let helper = if is_cut || most == 32 {
                "_loadTextUpTo"
            } else {
                "_loadText"
            };
            let expected = format!("return string({helper}({slot}, {most}));");
            assert_eq!(
                body(&skeleton, signature),
                expected,
                "{compiler} {signature}"
            );
        }
        for signature in OTHERS {
            assert_eq!(body(&skeleton, signature), "", "{compiler} {signature}");
        }
        // Only the functions that are needed are there, once.
        let helpers = |name: &str| {
            skeleton
                .matches(&format!(" function {name}(uint256 slot, "))
                .count()
        };
        assert_eq!(helpers("_loadTextUpTo"), 1, "{compiler}");
        assert_eq!(helpers("_loadText"), usize::from(!is_cut), "{compiler}");
        count += 1;
    }
    assert_eq!(count, 10);
}

#[test]
fn the_functions_that_read_texts_have_names_of_their_own() {
    for (compiler, code) in rows() {
        let skeleton = skeleton(&code, &[("limit()", "_loadTextUpTo()")]);
        let found = body(&skeleton, "symbol()");
        assert!(found.contains("(__loadTextUpTo("), "{compiler}: {found}");
        assert_eq!(skeleton.matches(" function __loadTextUpTo(").count(), 1);
    }
}

/// Which of the arguments is the key is only known with the right signature.
#[test]
fn wrong_signatures_get_no_text() {
    for (compiler, code) in rows() {
        let too_few = [
            ("uris(uint256)", "uris()"),
            ("uri_of(address,uint256)", "uri_of(address)"),
        ];
        let names = too_few.map(|(is, called)| {
            (
                keccak256_hex(is.as_bytes())[..10].to_string(),
                vec![called.to_string()],
            )
        });
        let analysis = analyze_bytecode(&code).0;
        let names = names.into_iter().collect();
        let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
        for (_, called) in too_few {
            assert_eq!(body(&skeleton, called), "", "{compiler} {called}");
        }
    }
}

#[test]
fn broken_texts_do_not_panic() {
    let break_code = |number: usize, code: &[u8]| {
        for end in (97 * number..code.len()).step_by(997) {
            skeleton(&code[..end], &[]);
        }
        for at in (41 * number..code.len()).step_by(431) {
            let mut code = code.to_vec();
            code[at] = code[at].wrapping_mul(31).wrapping_add(0x55);
            skeleton(&code, &[]);
        }
    };
    std::thread::scope(|scope| {
        for (number, (_, code)) in rows().enumerate() {
            scope.spawn(move || break_code(number, &code));
        }
    });
}
