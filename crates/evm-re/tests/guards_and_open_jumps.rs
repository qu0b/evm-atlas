//! A jump whose target nobody could compute can lead to a block that other ways lead to as well. What holds on all known
//! ways to that block does not have to hold on this one.

use evm_re::cfa::run_rc_cfa;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use std::collections::BTreeMap;

/// Hex, `@name` (pushes the address of a label), and `name:` (a `JUMPDEST`). The code, and the addresses.
fn asm(source: &str) -> (Vec<u8>, BTreeMap<&str, usize>) {
    let mut code = Vec::new();
    let mut labels = BTreeMap::new();
    let mut uses = Vec::new();
    for token in source.split_whitespace() {
        if let Some(name) = token.strip_prefix('@') {
            uses.push((code.len() + 1, name));
            code.extend([0x61, 0, 0]);
        } else if let Some(name) = token.strip_suffix(':') {
            labels.insert(name, code.len());
            code.push(0x5b);
        } else {
            code.extend(hex::decode(token).expect("hex token"));
        }
    }
    for (at, name) in uses {
        code[at..at + 2].copy_from_slice(&(labels[name] as u16).to_be_bytes());
    }
    (code, labels)
}

/// Jumps to `f` that the exploration cannot follow: a sum with the selector or with a slot, a word that is read one byte in
/// front of the place where it was stored, and one that is put together with memory that nobody has written.
const OPEN: [&str; 4] = [
    "@f 5f35 60e0 1c 63d0e30db0 18 01 56",
    "@f 5f 54 01 56",
    "@f 6008 1b 6020 52 601f 51 56",
    "@f 6020 52 6040 51 6020 51 17 56",
];

/// Whether every path to `f` has checked the call value, for all that is known. `way` begins behind the label `way`.
fn is_guarded(front: &str, way: &str) -> bool {
    let source = format!(
        "{front} 5f35 60e0 1c 63d0e30db0 14 @f 57 no: 5f5ffd way: {way} f: 34 5f 52 6020 5f f3"
    );
    let (code, labels) = asm(&source);
    let insns = disassemble(&code);
    let cfa = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]);
    cfa.callvalue_guarded_blocks.contains(&labels["f"])
}

#[test]
fn an_open_jump_can_bring_a_value() {
    for way in OPEN {
        assert!(!is_guarded("34 @way 57", way), "{way}");
        // Whoever gets to this jump has sent none.
        assert!(is_guarded("34 @no 57 33 @way 57", way), "{way}");
    }
    assert!(!is_guarded("34 @way 57", "@f 56"));
    assert!(is_guarded("34 @no 57 33 @way 57", "@f 56"));
    // This way ends.
    assert!(is_guarded("34 @way 57", "00"));
}
