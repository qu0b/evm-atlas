//! Time limit for a text in storage whose lengths all have to be tried. A body is only written if the function does the
//! same for every length, so the calls of all lengths are compared with each other.

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// `name: public(String[1024])`, compiled with Vyper 0.3.10. In front of the loop that copies the text, it squares
/// what the length leaves divided by 32, so no length says anything about the next one and each of them is tried. Then
/// it multiplies 30 numbers that are the same each time.
const CODE: &str = "5f3560e01c6306fdde0381186100c257346100c6576020806040528060400160205f54601f168002506003800280\
     02800280028002800280028002800280028002800280028002800280028002800280028002800280028002800280\
     0280028002800280028002505f54015f81601f0160051c602181116100c657801561009657905b80548160051b85\
     0152600101818118610082575b5050508051806020830101601f825f03163682375050601f19601f825160200101\
     169050810190506040f35b5f5ffd5b5f80fd";

/// CPU time of this thread, which other processes do not change. Elsewhere than on Linux, wall time.
fn cpu_time(start: Instant) -> Duration {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    let nanos = stat.split(' ').next().and_then(|n| n.parse().ok());
    nanos.map_or_else(|| start.elapsed(), Duration::from_nanos)
}

#[test]
fn many_lengths_of_a_text_are_compared_in_time() {
    let code = hex::decode(CODE).unwrap();
    let analysis = analyze_bytecode(&code).0;
    let names = BTreeMap::new();
    let start = Instant::now();
    let before = cpu_time(start);
    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &names);
    let taken = cpu_time(start).saturating_sub(before);
    println!("{} bytes: {taken:?}", code.len());
    // With a shorter way out, this would test nothing.
    assert!(skeleton.contains("1024))"), "{skeleton}");
    assert!(taken <= Duration::from_secs(10), "{taken:?}");
}
