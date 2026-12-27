use evm_re::metadata::{find_all_metadata, parse_metadata, strip_metadata};
use std::time::{Duration, Instant};

fn cbor_head(major: u8, n: u64) -> Vec<u8> {
    let base = major << 5;
    if n < 24 {
        vec![base | n as u8]
    } else if n <= u8::MAX as u64 {
        vec![base | 24, n as u8]
    } else if n <= u16::MAX as u64 {
        let mut out = vec![base | 25];
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out
    } else if n <= u32::MAX as u64 {
        let mut out = vec![base | 26];
        out.extend_from_slice(&(n as u32).to_be_bytes());
        out
    } else {
        let mut out = vec![base | 27];
        out.extend_from_slice(&n.to_be_bytes());
        out
    }
}

fn cbor_uint(n: u64) -> Vec<u8> {
    cbor_head(0, n)
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(2, bytes.len() as u64);
    out.extend_from_slice(bytes);
    out
}

fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = cbor_head(3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
    out
}

fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = cbor_head(4, items.len() as u64);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn cbor_map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor_head(5, entries.len() as u64);
    for (key, value) in entries {
        out.extend_from_slice(&cbor_text(key));
        out.extend_from_slice(value);
    }
    out
}

fn append_cbor(code: &mut Vec<u8>, cbor: &[u8]) {
    code.extend_from_slice(cbor);
    code.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
}

fn with_code(prefix: &[u8], cbor: &[u8]) -> Vec<u8> {
    let mut code = prefix.to_vec();
    append_cbor(&mut code, cbor);
    code
}

#[test]
fn solc_binary_version_and_ipfs() {
    let cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&[0x12; 34])),
        ("solc", cbor_bytes(&[0, 8, 26])),
    ]);
    let prefix = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let code = with_code(&prefix, &cbor);
    let (exec, meta) = strip_metadata(&code);
    assert_eq!(exec.len(), 6);
    let meta = meta.expect("solc metadata should parse");
    assert_eq!(meta.offset, prefix.len());
    assert_eq!(meta.tail_len, cbor.len() + 2);
    assert_eq!(meta.compiler.as_deref(), Some("solc"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.8.26"));
    assert_eq!(
        meta.ipfs_hex.as_deref(),
        Some(&*format!("0x{}", "12".repeat(34)))
    );
    assert!(meta.swarm_hex.is_none());
    assert!(!meta.experimental);
    assert_eq!(meta.keys, vec!["ipfs", "solc"]);
}

#[test]
fn solc_string_version_swarm_and_experimental() {
    for swarm_key in ["bzzr0", "bzzr1"] {
        let cbor = cbor_map(&[
            (swarm_key, cbor_bytes(&[0xab; 32])),
            ("solc", cbor_text("0.8.26+commit.8a97fa7a")),
            ("experimental", vec![0xf5]),
            ("extra", cbor_array(&[cbor_uint(1), cbor_text("ignored")])),
        ]);
        let code = with_code(&[0x60, 0x00], &cbor);
        let meta = parse_metadata(&code).expect("metadata should parse");
        assert_eq!(meta.compiler.as_deref(), Some("solc"));
        assert_eq!(
            meta.compiler_version.as_deref(),
            Some("0.8.26+commit.8a97fa7a")
        );
        assert_eq!(
            meta.swarm_hex.as_deref(),
            Some(&*format!("0x{}", "ab".repeat(32)))
        );
        assert!(meta.ipfs_hex.is_none());
        assert!(meta.experimental);
        assert!(meta.keys.iter().any(|k| k == "extra"));
    }

    let cbor = cbor_map(&[("solc", cbor_text("0.8.20")), ("experimental", vec![0xf4])]);
    let meta = parse_metadata(&with_code(&[0x00], &cbor)).expect("metadata should parse");
    assert!(!meta.experimental);
}

#[test]
fn vyper_legacy_array_forms() {
    let flat = cbor_array(&[cbor_uint(0), cbor_uint(2), cbor_uint(4)]);
    let meta = parse_metadata(&with_code(&[0x60, 0x00], &flat)).expect("vyper array should parse");
    assert_eq!(meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.2.4"));
    assert!(meta.keys.iter().any(|k| k == "vyper_array"));

    let wrapped = cbor_array(&[cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(3)]),
    )])]);
    let meta =
        parse_metadata(&with_code(&[0x60, 0x00], &wrapped)).expect("wrapped vyper should parse");
    assert_eq!(meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.3.3"));
    assert_eq!(meta.keys, vec!["vyper"]);
}

#[test]
fn vyper_map_forms_and_integrity() {
    let map = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(10)]),
    )]);
    let meta = parse_metadata(&with_code(&[0x60, 0x00], &map)).expect("vyper map should parse");
    assert_eq!(meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.3.10"));

    let string_version = cbor_map(&[("vyper", cbor_text("0.3.10"))]);
    let meta = parse_metadata(&with_code(&[0x60, 0x00], &string_version)).expect("string version");
    assert_eq!(meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.3.10"));

    let v4 = cbor_map(&[
        (
            "vyper",
            cbor_array(&[cbor_uint(0), cbor_uint(4), cbor_uint(0)]),
        ),
        ("integrity", cbor_bytes(&[0xcd; 32])),
    ]);
    let meta = parse_metadata(&with_code(&[0x60, 0x00], &v4)).expect("vyper 0.4 should parse");
    assert_eq!(meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.4.0"));
    assert!(meta.keys.iter().any(|k| k == "integrity"));
    assert!(meta.ipfs_hex.is_none() && meta.swarm_hex.is_none());
}

#[test]
fn vyper_immutable_trailers() {
    let code_prefix = [0x60, 0x80, 0x60, 0x40, 0x52];
    let cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(10)]),
    )]);
    let base = with_code(&code_prefix, &cbor);

    for slots in [1usize, 4] {
        let mut bytecode = base.clone();
        bytecode.extend(std::iter::repeat_n(0x11u8, slots * 32));
        let meta = parse_metadata(&bytecode).expect("vyper immutable trailer should parse");
        assert_eq!(meta.offset, code_prefix.len());
        assert_eq!(meta.tail_len, bytecode.len() - meta.offset);
        assert_eq!(meta.compiler.as_deref(), Some("vyper"));
        assert_eq!(meta.compiler_version.as_deref(), Some("0.3.10"));
    }

    // Non-32-byte-aligned trailing data after the CBOR tail is also tolerated within bounds.
    let mut bytecode = base;
    bytecode.extend(std::iter::repeat_n(0x22u8, 32 + 7));
    let meta = parse_metadata(&bytecode).expect("non-aligned vyper trailer should parse");
    assert_eq!(meta.offset, code_prefix.len());
    assert_eq!(meta.tail_len, bytecode.len() - meta.offset);
    assert_eq!(meta.compiler.as_deref(), Some("vyper"));
}

#[test]
fn extra_compiler_keys() {
    let cases = [
        ("fe", cbor_text("0.2.1"), "0.2.1"),
        (
            "solang",
            cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(0)]),
            "0.3.0",
        ),
        ("huff", cbor_bytes(&[0, 3, 2]), "0.3.2"),
        ("solar", cbor_bytes(&[0, 3, 1]), "0.3.1"),
    ];
    for (key, value, expected_version) in cases {
        let cbor = cbor_map(&[(key, value.clone())]);
        let meta =
            parse_metadata(&with_code(&[0x60, 0x00], &cbor)).expect("known key should parse");
        assert_eq!(meta.compiler.as_deref(), Some(key));
        assert_eq!(meta.compiler_version.as_deref(), Some(expected_version));
        assert_eq!(meta.keys, vec![key]);
        // The digest of the source next to it does not make this solc.
        let digest = cbor_bytes(&[0x11; 34]);
        let cbor = cbor_map(&[("ipfs", digest), (key, value)]);
        let meta = parse_metadata(&with_code(&[0x60, 0x00], &cbor)).expect("known keys");
        assert_eq!(meta.compiler.as_deref(), Some(key));
        assert_eq!(meta.compiler_version.as_deref(), Some(expected_version));
    }
}

#[test]
fn adversarial_huge_container_lengths_return_fast() {
    let huge_f = 0xffu8;
    let candidates = [
        // array(2^64 - 1)
        vec![
            0x9b, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f,
        ],
        // map(2^64 - 1)
        vec![
            0xbb, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f,
        ],
        // map with unknown key whose value is a huge array
        vec![
            0xa1, 0x62, b'z', b'z', 0x9b, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f,
            huge_f,
        ],
        // map with unknown key whose value is a 2^64-1 byte string (checked_add overflow)
        vec![
            0xa1, 0x62, b'z', b'z', 0x5b, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f,
            huge_f,
        ],
        // map key text string claiming 2^64-1 bytes (checked_add overflow)
        vec![
            0xa1, 0x7b, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, huge_f, 0x00,
        ],
    ];
    for cbor in candidates {
        let code = with_code(&[0x60, 0x00], &cbor);
        let start = Instant::now();
        assert!(parse_metadata(&code).is_none());
        assert!(find_all_metadata(&code).is_empty());
        assert!(start.elapsed() < Duration::from_millis(100));
    }
}

#[test]
fn adversarial_deep_nesting_returns_none() {
    let mut nested_arrays = vec![0x81u8; 100];
    nested_arrays.push(0x00);
    let cbor = cbor_map(&[("zz", nested_arrays)]);
    assert!(parse_metadata(&with_code(&[0x60, 0x00], &cbor)).is_none());

    let mut nested_tags = vec![0xc0u8; 100];
    nested_tags.push(0x00);
    let cbor = cbor_map(&[("zz", nested_tags)]);
    assert!(parse_metadata(&with_code(&[0x60, 0x00], &cbor)).is_none());

    // Nested arrays inside Vyper's top-level array form must also be depth-bounded.
    let mut nested_array_top = vec![0x81u8; 101];
    nested_array_top.push(0x00);
    let cbor = cbor_array(&[nested_array_top]);
    assert!(parse_metadata(&with_code(&[0x60, 0x00], &cbor)).is_none());
}

#[test]
fn adversarial_truncated_and_invalid_utf8() {
    // "ipfs" key claiming a 34-byte digest but only 10 bytes present.
    let mut truncated = vec![0xa1];
    truncated.extend_from_slice(&cbor_text("ipfs"));
    truncated.push(0x58);
    truncated.push(0x22);
    truncated.extend_from_slice(&[0x12; 10]);
    assert!(parse_metadata(&with_code(&[0x60, 0x00], &truncated)).is_none());

    // Invalid UTF-8 map key.
    let mut invalid_utf8 = vec![0xa1, 0x62, 0xff, 0xfe, 0x00];
    invalid_utf8.resize(8, 0x00);
    assert!(parse_metadata(&with_code(&[0x60, 0x00], &invalid_utf8)).is_none());
}

#[test]
fn adversarial_random_zero_and_short_bytecodes() {
    for len in 0..=10usize {
        let zeros = vec![0u8; len];
        assert!(parse_metadata(&zeros).is_none());
        let (_exec, meta) = strip_metadata(&zeros);
        assert!(meta.is_none());
        assert!(find_all_metadata(&zeros).is_empty());

        let mut state = 0x9e3779b97f4a7c15u64;
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 33) as u8
            })
            .collect();
        let _ = parse_metadata(&bytes);
        let _ = strip_metadata(&bytes);
        let _ = find_all_metadata(&bytes);
    }
}

#[test]
fn rejects_false_positive_trailing_00_10() {
    let mut plain = vec![0x60u8; 30];
    plain.extend_from_slice(&[0x00, 0x10]);
    assert!(parse_metadata(&plain).is_none());

    // Even a well-formed CBOR map with an unknown key must not be treated as compiler metadata.
    let mut fake_slice = vec![0xa1, 0x62, b'z', b'z', 0x00];
    fake_slice.resize(16, 0x00);
    let mut code = vec![0x60u8; 5];
    code.extend_from_slice(&fake_slice);
    code.extend_from_slice(&[0x00, 0x10]);
    assert!(parse_metadata(&code).is_none());
}

#[test]
fn find_all_metadata_in_factory_bytecode() {
    let child_cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&[0x34; 34])),
        ("solc", cbor_bytes(&[0, 8, 20])),
    ]);
    let child_runtime = with_code(&[0x60, 0x80, 0x60, 0x40], &child_cbor);

    let mut outer_body = vec![0x60, 0x80, 0x60, 0x40, 0x52];
    outer_body.extend_from_slice(&child_runtime);
    outer_body.extend_from_slice(&[0x00, 0x00]);

    let inner_cbor_offset = 5 + 4; // outer code prefix 5 + child code prefix 4
    let outer_cbor_offset = outer_body.len();

    let outer_cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&[0x56; 34])),
        ("solc", cbor_bytes(&[0, 8, 26])),
    ]);
    let mut bytecode = outer_body;
    append_cbor(&mut bytecode, &outer_cbor);

    let found = find_all_metadata(&bytecode);
    assert_eq!(found.len(), 2, "expected child and outer metadata");
    assert_eq!(found[0].offset, inner_cbor_offset);
    assert_eq!(found[1].offset, outer_cbor_offset);
    assert_eq!(found[0].compiler.as_deref(), Some("solc"));
    assert_eq!(found[0].compiler_version.as_deref(), Some("0.8.20"));
    assert_eq!(
        found[0].ipfs_hex.as_deref(),
        Some(&*format!("0x{}", "34".repeat(34)))
    );
    assert_eq!(found[1].compiler.as_deref(), Some("solc"));
    assert_eq!(found[1].compiler_version.as_deref(), Some("0.8.26"));
    assert_eq!(
        found[1].ipfs_hex.as_deref(),
        Some(&*format!("0x{}", "56".repeat(34)))
    );

    let outer = parse_metadata(&bytecode).expect("outer metadata should parse");
    assert_eq!(outer, found[1]);

    // Single-metadata bytecode must not duplicate results.
    let single = find_all_metadata(&child_runtime);
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].offset, 4);
}

#[test]
fn vyper_legacy_flat_array_requires_leading_zero() {
    let not_vyper = cbor_array(&[cbor_uint(1), cbor_uint(2), cbor_uint(3)]);
    assert!(parse_metadata(&with_code(&[0x60, 0x00], &not_vyper)).is_none());
}

#[test]
fn cbor_indefinite_negative_floats_tags_and_noncanonical() {
    let mut tagged = vec![0xc1];
    tagged.extend(cbor_uint(42));
    let cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&[0x12; 34])),
        ("solc", cbor_bytes(&[0, 8, 26])),
        ("neg", vec![0x20]),
        ("neg24", vec![0x38, 0x18]),
        ("float16", vec![0xf9, 0x3c, 0x00]),
        ("float32", vec![0xfa, 0x3f, 0x80, 0x00, 0x00]),
        (
            "float64",
            vec![0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        ("null", vec![0xf6]),
        ("tagged", tagged),
    ]);
    let meta = parse_metadata(&with_code(&[0x60, 0x00], &cbor))
        .expect("floats, negatives, tags and simple values should be skipped");
    assert_eq!(meta.compiler_version.as_deref(), Some("0.8.26"));
    assert_eq!(meta.keys.len(), 9);

    // Truncated float16 payload.
    let truncated_float = cbor_map(&[("solc", cbor_bytes(&[0, 8, 26])), ("f16", vec![0xf9, 0x3c])]);
    assert!(parse_metadata(&with_code(&[0x60, 0x00], &truncated_float)).is_none());

    // Indefinite-length containers / byte strings and the break byte are rejected.
    let mut indefinite_array = cbor_map(&[("solc", cbor_bytes(&[0, 8, 26]))]);
    indefinite_array.extend_from_slice(&[0x9f, 0x00, 0xff]);
    let mut top_indef_map = vec![0xbf];
    top_indef_map.extend_from_slice(&cbor_text("solc"));
    top_indef_map.extend_from_slice(&cbor_bytes(&[0, 8, 26]));
    top_indef_map.push(0xff);
    let indefinite = [
        indefinite_array,
        top_indef_map,
        cbor_map(&[
            ("solc", cbor_bytes(&[0, 8, 26])),
            ("bs", vec![0x5f, 0x41, 0x00, 0xff]),
        ]),
        cbor_map(&[("solc", cbor_bytes(&[0, 8, 26])), ("brk", vec![0xff])]),
    ];
    for cbor in indefinite {
        assert!(parse_metadata(&with_code(&[0x60, 0x00], &cbor)).is_none());
    }

    // Non-canonical over-wide encodings are rejected.
    let mut overwide_bytes = vec![0xa1];
    overwide_bytes.extend_from_slice(&cbor_text("solc"));
    overwide_bytes.extend_from_slice(&[0x58, 0x03, 0x00, 0x08, 0x1a]);
    let mut overwide_array = vec![0xa1];
    overwide_array.extend_from_slice(&cbor_text("solc"));
    overwide_array.extend_from_slice(&[0x98, 0x03, 0x00, 0x08, 0x1a]);
    let overwide_noncanonical = [
        overwide_bytes,
        overwide_array,
        cbor_map(&[("solc", cbor_bytes(&[0, 8, 26])), ("n", vec![0x38, 0x10])]),
        cbor_map(&[("solc", cbor_bytes(&[0, 8, 26])), ("s", vec![0xf8, 0x10])]),
    ];
    for cbor in overwide_noncanonical {
        assert!(parse_metadata(&with_code(&[0x60, 0x00], &cbor)).is_none());
    }
}

#[test]
fn vyper_trailer_false_positive_rejection_and_nearest_candidate() {
    // Ordinary Solidity metadata followed by zero padding is not Vyper metadata.
    let solc_cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&[0x12; 34])),
        ("solc", cbor_bytes(&[0, 8, 26])),
    ]);
    let mut solc_with_zeros = with_code(&[0x60, 0x80, 0x60, 0x40, 0x52], &solc_cbor);
    solc_with_zeros.extend(std::iter::repeat_n(0u8, 64));
    assert!(parse_metadata(&solc_with_zeros).is_none());
    assert!(strip_metadata(&solc_with_zeros).1.is_none());

    // Plain bytecode containing Vyper-like text/bytes and trailing zeros.
    let mut plain = vec![0x60u8; 80];
    plain.extend_from_slice(b"vyper");
    plain.extend_from_slice(&[0xa1, 0x65, b'v', b'y', b'p', b'e', b'r']);
    plain.extend(std::iter::repeat_n(0u8, 64));
    assert!(parse_metadata(&plain).is_none());

    // An embedded valid Vyper CBOR tail followed by zero padding is padding, not immutables.
    let vyper_cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(10)]),
    )]);
    let mut embedded_then_zeros = with_code(&[0x60, 0x80, 0x60, 0x40, 0x52], &vyper_cbor);
    embedded_then_zeros.extend(std::iter::repeat_n(0u8, 64));
    assert!(parse_metadata(&embedded_then_zeros).is_none());

    // Nearest valid Vyper trailer wins over a farther aligned embedded candidate.
    let early_cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(10)]),
    )]);
    let late_cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(4), cbor_uint(0)]),
    )]);
    let late_tail_len = late_cbor.len() + 2;
    // Total layout: prefix(5) + early_tail + gap + late_tail + trailer(39).
    // Choose gap so that the early tail is 64 bytes from the end (32-aligned) while the
    // late tail is 39 bytes from the end (non-aligned).
    let gap_len = 25 - late_tail_len;
    let mut bytecode = with_code(&[0x60, 0x80, 0x60, 0x40, 0x52], &early_cbor);
    let early_end = bytecode.len();
    bytecode.extend(std::iter::repeat_n(0x60u8, gap_len));
    let late_offset = bytecode.len();
    append_cbor(&mut bytecode, &late_cbor);
    bytecode.extend(std::iter::repeat_n(0x22u8, 39));
    assert_eq!(bytecode.len() - early_end, 64);
    assert_eq!(bytecode.len() - (late_offset + late_tail_len), 39);

    let meta = parse_metadata(&bytecode).expect("nearest vyper trailer should parse");
    assert_eq!(meta.offset, late_offset);
    assert_eq!(meta.compiler_version.as_deref(), Some("0.4.0"));
    assert_eq!(meta.tail_len, bytecode.len() - late_offset);

    let all = find_all_metadata(&bytecode);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].compiler_version.as_deref(), Some("0.3.10"));
    assert_eq!(all[1].compiler_version.as_deref(), Some("0.4.0"));
}

#[test]
fn find_all_metadata_24k_adversarial_is_fast_and_non_overlapping() {
    const N: usize = 24_576;

    let mut alternating = Vec::with_capacity(N);
    for i in 0..N {
        alternating.push(if i % 2 == 0 { 0x00 } else { 0x10 });
    }
    let start = Instant::now();
    assert!(find_all_metadata(&alternating).is_empty());
    assert!(start.elapsed() < Duration::from_millis(500));

    // Repeated plausible 1024-byte length suffixes pointing at CBOR-ish headers.
    let mut nested_like = Vec::with_capacity(N);
    let pattern = [0xa1u8, 0x62, b'z', b'z', 0x00, 0x04, 0x00];
    while nested_like.len() < N {
        nested_like.extend_from_slice(&pattern);
    }
    nested_like.truncate(N);
    let start = Instant::now();
    let _ = find_all_metadata(&nested_like);
    assert!(start.elapsed() < Duration::from_millis(500));

    // Repeated complete metadata blocks: many valid hits must stay disjoint and sorted.
    let block_cbor = cbor_map(&[("solc", cbor_bytes(&[0, 8, 26]))]);
    let mut block = block_cbor.clone();
    block.extend_from_slice(&(block_cbor.len() as u16).to_be_bytes());
    let mut repeated = Vec::with_capacity(N);
    while repeated.len() + block.len() <= N {
        repeated.extend_from_slice(&block);
    }
    repeated.resize(N, 0);
    let start = Instant::now();
    let found = find_all_metadata(&repeated);
    assert!(start.elapsed() < Duration::from_millis(500));
    assert!(!found.is_empty());
    let mut prev_end = 0usize;
    for meta in &found {
        assert!(meta.offset >= prev_end, "metadata tails must not overlap");
        assert_eq!(meta.offset + meta.tail_len, meta.offset + block.len());
        assert!(meta.offset + meta.tail_len <= repeated.len());
        prev_end = meta.offset + meta.tail_len;
    }
}

#[test]
fn find_all_metadata_drops_overlapping_inner_tail() {
    let inner_cbor = cbor_map(&[("solc", cbor_bytes(&[0, 8, 20]))]);
    let inner_len = inner_cbor.len() as u16;
    let mut inner_tail = inner_cbor;
    inner_tail.extend_from_slice(&inner_len.to_be_bytes());
    let outer_cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&inner_tail)),
        ("solc", cbor_bytes(&[0, 8, 26])),
    ]);
    let code = with_code(&[0x60, 0x80, 0x60, 0x40, 0x52], &outer_cbor);
    let found = find_all_metadata(&code);
    assert_eq!(found.len(), 1, "inner tail is inside outer metadata");
    assert_eq!(found[0].offset, 5);
    assert_eq!(found[0].compiler_version.as_deref(), Some("0.8.26"));
    assert_eq!(
        found[0],
        parse_metadata(&code).expect("outer metadata parses")
    );
}

#[test]
fn deterministic_fuzz_invariants() {
    fn next(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    let seeds = [
        with_code(
            &[0x60, 0x80, 0x60, 0x40, 0x52, 0x00],
            &cbor_map(&[
                ("ipfs", cbor_bytes(&[0x12; 34])),
                ("solc", cbor_bytes(&[0, 8, 26])),
            ]),
        ),
        with_code(
            &[0x60, 0x00],
            &cbor_map(&[
                ("bzzr1", cbor_bytes(&[0xab; 32])),
                ("solc", cbor_text("0.8.26+commit.8a97fa7a")),
                ("experimental", vec![0xf5]),
            ]),
        ),
        with_code(
            &[0x60, 0x00],
            &cbor_map(&[(
                "vyper",
                cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(10)]),
            )]),
        ),
        with_code(
            &[0x60, 0x00],
            &cbor_array(&[cbor_uint(0), cbor_uint(2), cbor_uint(4)]),
        ),
        {
            let mut v = with_code(
                &[0x60, 0x80, 0x60, 0x40, 0x52],
                &cbor_map(&[("vyper", cbor_text("0.3.10"))]),
            );
            v.extend(std::iter::repeat_n(0x11u8, 32 + 7));
            v
        },
    ];

    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut parsed_count = 0usize;
    for case in 0..500usize {
        let bytes: Vec<u8> = if case % 2 == 0 {
            let len = (next(&mut state) % 192) as usize;
            (0..len).map(|_| (next(&mut state) >> 24) as u8).collect()
        } else {
            let mut v = seeds[(next(&mut state) as usize) % seeds.len()].clone();
            let mutations = 1 + (next(&mut state) % 5) as usize;
            for _ in 0..mutations {
                match next(&mut state) % 5 {
                    0 if !v.is_empty() => {
                        let idx = (next(&mut state) as usize) % v.len();
                        v[idx] ^= 1u8 << (next(&mut state) % 8);
                    }
                    1 if !v.is_empty() => {
                        let idx = (next(&mut state) as usize) % v.len();
                        v.remove(idx);
                    }
                    2 => {
                        let idx = (next(&mut state) as usize) % (v.len() + 1);
                        v.insert(idx, (next(&mut state) >> 32) as u8);
                    }
                    3 if !v.is_empty() => {
                        let keep = (next(&mut state) as usize) % (v.len() + 1);
                        v.truncate(keep);
                    }
                    _ => {
                        let extra = (next(&mut state) % 40) as usize;
                        v.extend((0..extra).map(|_| (next(&mut state) >> 24) as u8));
                    }
                }
            }
            v
        };

        let meta = parse_metadata(&bytes);
        let (exec, strip_meta) = strip_metadata(&bytes);
        assert_eq!(meta, strip_meta);
        if let Some(m) = &meta {
            parsed_count += 1;
            assert_eq!(exec.len(), m.offset, "case {case}");
            assert_eq!(m.offset + m.tail_len, bytes.len(), "case {case}");
            assert!(m.tail_len >= 2, "case {case}");
            assert!(m.offset <= bytes.len(), "case {case}");
        } else {
            assert_eq!(exec.len(), bytes.len(), "case {case}");
        }

        let all = find_all_metadata(&bytes);
        let mut prev_end = 0usize;
        for (i, m) in all.iter().enumerate() {
            assert!(m.offset + m.tail_len <= bytes.len(), "case {case}");
            assert!(m.offset >= prev_end, "case {case}: overlapping tails");
            if i > 0 {
                assert!(
                    m.offset > all[i - 1].offset,
                    "case {case}: duplicate offset"
                );
            }
            prev_end = m.offset + m.tail_len;
            let end = m.offset + m.tail_len;
            assert_eq!(
                parse_metadata(&bytes[..end]).as_ref(),
                Some(m),
                "case {case}"
            );
        }
    }
    assert!(
        parsed_count > 0,
        "fuzz corpus should exercise successful parses"
    );
}

#[test]
fn contract_metadata_json_backward_compatible() {
    let cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&[0x12; 34])),
        ("solc", cbor_bytes(&[0, 8, 26])),
    ]);
    let code = with_code(&[0x60, 0x80, 0x60, 0x40, 0x52, 0x00], &cbor);
    let meta = parse_metadata(&code).expect("metadata should parse");
    let json = serde_json::to_string(&meta).expect("serialize metadata");
    let expected_ipfs = format!("0x{}", "12".repeat(34));
    let expected = format!(
        "{{\"offset\":6,\"tail_len\":{},\"compiler\":\"solc\",\"compiler_version\":\"0.8.26\",\"ipfs_hex\":\"{}\",\"swarm_hex\":null,\"experimental\":false,\"keys\":[\"ipfs\",\"solc\"]}}",
        cbor.len() + 2,
        expected_ipfs
    );
    assert_eq!(json, expected);
    let roundtrip: evm_re::metadata::ContractMetadata =
        serde_json::from_str(&json).expect("deserialize metadata");
    assert_eq!(roundtrip, meta);
}

/// The end of a contract from solx 0.1.8, with the `INVALID` in front of its metadata. The version is a text of 22
/// bytes, and its length has a byte of its own: `78 16`, where `76` is the shortest form.
const SOLX_TAIL: &str = "fea2646970667358221220a106c8aa512addff8979da52a9dc94e4dfd0a27308b0daea5728ff724e225f3e64736f6c637816736f6c783a302e312e383b736f6c633a302e382e33340047";

#[test]
fn version_of_solx_has_a_longer_length_than_it_needs() {
    let tail = hex::decode(SOLX_TAIL).expect("hex");
    let (code, meta) = strip_metadata(&tail);
    let meta = meta.expect("metadata of solx");
    assert_eq!(code, [0xfe]);
    assert_eq!(meta.compiler.as_deref(), Some("solx"));
    assert_eq!(
        meta.compiler_version.as_deref(),
        Some("solx:0.1.8;solc:0.8.34")
    );
    assert!(
        meta.ipfs_hex
            .is_some_and(|hash| hash.starts_with("0x1220a106"))
    );
    assert_eq!(meta.keys, ["ipfs", "solc"]);

    for end in 0..tail.len() {
        assert!(parse_metadata(&tail[..end]).is_none(), "{end} bytes");
    }
}

/// Only the version may be written like that, and it has to end where the metadata ends.
#[test]
fn other_lengths_have_to_be_the_shortest() {
    let version = "solx:0.1.8;solc:0.8.34";
    let long_text = |text: &str, len: u8| [&[0x78, len][..], text.as_bytes()].concat();
    let entry = |key: Vec<u8>, value: Vec<u8>| [vec![0xa1], key, value].concat();
    let is_metadata = |cbor: &[u8]| parse_metadata(&with_code(&[0xfe], cbor)).is_some();
    assert!(is_metadata(&entry(
        cbor_text("solc"),
        long_text(version, 22)
    )));
    for (name, cbor) in [
        (
            "one byte less",
            entry(cbor_text("solc"), long_text(version, 21)),
        ),
        (
            "one byte more",
            entry(cbor_text("solc"), long_text(version, 23)),
        ),
        ("a key", entry(long_text("solc", 4), cbor_text(version))),
        (
            "two bytes of length",
            entry(
                cbor_text("solc"),
                [&[0x79, 0, 22], version.as_bytes()].concat(),
            ),
        ),
    ] {
        assert!(!is_metadata(&cbor), "{name}");
    }
}
